//! The shares a [`Client`](super::Client) keeps connected.

use crate::{Error, Session, Tree, sync_helpers::*};
use maybe_async::maybe_async;
use secrecy::ExposeSecret;
use sspi::AuthIdentity;
use std::collections::HashMap;

use super::{
    connections::{ConnectionKey, KeyedLocks},
    unc_path::UncPath,
};

/// (Internal)
///
/// A connected share: its tree, the session that connected it, and that session's
/// connection.
#[derive(Clone)]
pub(super) struct ConnectedShare {
    /// The connection of `session`.
    pub(super) connection: ConnectionKey,
    pub(super) session: Arc<Session>,
    pub(super) tree: Arc<Tree>,
}

/// (Internal)
///
/// A share the client keeps, and the identity that connected it.
pub(super) struct ShareEntry {
    pub(super) share: ConnectedShare,
    /// The identity that connected the tree. Only this identity may use the tree
    /// (MS-SMB2 3.2.4.2), and DFS referrals from it connect with it.
    pub(super) identity: AuthIdentity,
}

impl ShareEntry {
    /// Whether `identity` is the one that connected the tree: the same user name
    /// (ASCII case ignored, as Windows does) and the same password.
    fn is_connected_as(&self, identity: &AuthIdentity) -> bool {
        self.identity
            .username
            .eq_ignore_ascii_case(&identity.username)
            && self.identity.password.expose_secret() == identity.password.expose_secret()
    }
}

/// (Internal)
///
/// The connected shares of a client, by UNC path without its file path.
#[derive(Default)]
pub(super) struct Shares {
    map: Mutex<HashMap<UncPath, ShareEntry>>,
    /// Makes looking up, connecting and adding a share one step per share.
    locks: KeyedLocks<UncPath>,
}

#[maybe_async]
impl Shares {
    /// Returns the lock of the share `target`, a path with no file path. Hold its guard
    /// while looking up, connecting and adding the share.
    pub(super) async fn lock(&self, target: &UncPath) -> crate::Result<Arc<Mutex<()>>> {
        self.locks.get(target).await
    }

    /// Returns the connected share `target`, a path with no file path, if `identity`
    /// connected it. Fails with [`Error::CredentialConflict`] if another identity did.
    pub(super) async fn reuse(
        &self,
        target: &UncPath,
        identity: &AuthIdentity,
    ) -> crate::Result<Option<ConnectedShare>> {
        let shares = self.map.lock().await?;
        let Some(entry) = shares.get(target) else {
            return Ok(None);
        };
        if !entry.is_connected_as(identity) {
            return Err(Error::CredentialConflict(target.clone()));
        }
        Ok(Some(entry.share.clone()))
    }

    /// Adds the share `target`, a path with no file path.
    pub(super) async fn insert(&self, target: UncPath, entry: ShareEntry) -> crate::Result<()> {
        self.map.lock().await?.insert(target, entry);
        Ok(())
    }

    /// Calls `f` with the connected share of `path`.
    pub(super) async fn with<R>(
        &self,
        path: &UncPath,
        f: impl FnOnce(&ShareEntry) -> R,
    ) -> crate::Result<R> {
        let tree_path = path.clone().with_no_path();
        let shares = self.map.lock().await?;
        let entry = shares.get(&tree_path).ok_or_else(|| {
            Error::NotFound(format!("No connected share found for path: {path}",))
        })?;
        Ok(f(entry))
    }

    /// Disconnects every share and forgets them. Returns the first error, after trying
    /// them all.
    pub(super) async fn disconnect_all(&self) -> crate::Result<()> {
        let mut shares = self.map.lock().await?;
        let result = Self::disconnect_trees(shares.values().map(|s| s.share.tree.as_ref())).await;
        shares.clear();
        result
    }

    /// Disconnects every tree in `trees`, also after one fails, and returns the first error.
    async fn disconnect_trees<'t>(trees: impl Iterator<Item = &'t Tree>) -> crate::Result<()> {
        let mut result = Ok(());
        for tree in trees {
            if let Err(e) = tree.disconnect().await {
                log::warn!("Failed to disconnect a tree while closing the client: {e}");
                if result.is_ok() {
                    result = Err(e);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::Shares;
    use crate::{
        msg_handler::HandlerReference,
        session::{ChannelMessageHandler, SessionAndChannel, SessionInfo, SessionMessageHandler},
        sync_helpers::RwLock,
        tree::tests::{is_disconnected, tree_for_test},
    };
    use std::sync::Arc;

    /// A tree that fails to disconnect doesn't keep the others connected.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_disconnect_trees_continues_after_failure() {
        // No worker: every TREE_DISCONNECT fails to send.
        let connection = crate::connection::tests::handler_without_worker();
        let session_info = Arc::new(RwLock::new(SessionInfo::new(1)));
        let setup = Arc::new(RwLock::new(SessionAndChannel::new(1, session_info)));
        let channel = ChannelMessageHandler::make_for_setup(&setup, &connection, false)
            .await
            .expect("session info is readable");
        let session =
            HandlerReference::new(SessionMessageHandler::new(HandlerReference::new(channel)));
        let trees = (1..=3)
            .map(|id| tree_for_test(&session, id))
            .collect::<Vec<_>>();

        let result = Shares::disconnect_trees(trees.iter()).await;
        assert!(result.is_err(), "the failed disconnects must be reported");
        for (i, tree) in trees.iter().enumerate() {
            assert!(is_disconnected(tree), "tree {i} is still connected");
        }
    }
}
