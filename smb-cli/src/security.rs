use std::str::FromStr;

use super::Cli;
use clap::{Parser, Subcommand};
use smb::*;

#[derive(Parser, Debug)]
pub struct SecurityCmd {
    /// The path of the object to work on
    pub path: UncPath,
    #[command(subcommand)]
    pub subcommand: SecuritySubCommand,
}

#[derive(Subcommand, Debug)]
pub enum SecuritySubCommand {
    /// Displays the security descriptor of a file or directory.
    Get(GetSecurityCmd),
    /// Sets the security descriptor of a file or directory.
    Set(SetSecurityCmd),
}

#[derive(Parser, Debug)]
pub struct GetSecurityCmd {
    #[arg(long)]
    pub dacl: bool,
}

#[derive(Parser, Debug)]
pub struct SetSecurityCmd {
    /// DACLs to add. This is how you can add allow/deny access for users and groups on the object.
    /// Format: (allow|deny):SID:hex-mask
    ///
    /// Example: --add-dacl "allow:S-1-5-21-78297438...:101002ff" - will add the specified SID with the specified mask as an allow ACE.
    #[arg(long, action = clap::ArgAction::Append)]
    pub add_dacl: Vec<DaclEntryArg>,

    /// Remove DACL entries for the specified SIDs.
    ///
    /// Note: this action is applied before any additions via `--add-dacl`.
    #[arg(long, action = clap::ArgAction::Append)]
    pub remove_dacl: Vec<SID>,

    /// Force update ACLs.
    /// * For DACLs, this will overwrite existing DACL entries with same SID.
    #[arg(long, short)]
    pub force: bool,
}

impl SetSecurityCmd {
    /// Applies `--remove-dacl`, then `--add-dacl`, to `dacl`.
    ///
    /// An added entry whose SID already has an explicit allow or deny ACE is
    /// skipped, unless `--force` is set: then every explicit ACE for the SID
    /// is removed, and one new ACE with no flags is inserted. Inherited ACEs
    /// are left alone. Returns the number of skipped entries.
    fn apply_dacl(&self, dacl: &mut ACL) -> usize {
        fn ace_sid(ace: &ACE) -> Option<&SID> {
            match &ace.value {
                AceValue::AccessAllowed(ace) => Some(&ace.sid),
                AceValue::AccessDenied(ace) => Some(&ace.sid),
                _ => None,
            }
        }
        let is_explicit_for =
            |ace: &ACE, sid: &SID| !ace.ace_flags.inherited() && ace_sid(ace) == Some(sid);

        // Remove DACLs. Warn if SID not found
        for sid in &self.remove_dacl {
            let initial_len = dacl.ace.len();
            dacl.ace.retain(|ace| ace_sid(ace) != Some(sid));
            if dacl.ace.len() == initial_len {
                log::warn!("No ACE found for SID {}, cannot remove", sid);
            }
            log::debug!(
                "Removed {} DACL entries for SID {}",
                initial_len - dacl.ace.len(),
                sid
            );
        }

        // Add DACLs
        let mut skipped = 0;
        for entry in &self.add_dacl {
            let access_ace_value_inner = AccessAce {
                access_mask: entry.mask,
                sid: entry.sid.clone(),
            };
            let value = match entry.allow {
                AceType::AccessAllowed => AceValue::AccessAllowed(access_ace_value_inner),
                AceType::AccessDenied => AceValue::AccessDenied(access_ace_value_inner),
                _ => unimplemented!("Unsupported ACE type"),
            };

            if dacl.ace.iter().any(|ace| is_explicit_for(ace, &entry.sid)) {
                if !self.force {
                    log::warn!(
                        "ACE for SID {} with mask {:x?} already exists, skipping (use --force to overwrite)",
                        entry.sid,
                        entry.mask
                    );
                    skipped += 1;
                    continue;
                }
                log::debug!(
                    "ACE for SID {} already exists, overwriting (mask {:x?})",
                    entry.sid,
                    entry.mask
                );
                dacl.ace.retain(|ace| !is_explicit_for(ace, &entry.sid));
            } else {
                log::debug!(
                    "Adding ACE for SID {} with mask {:x?}",
                    entry.sid,
                    entry.mask
                );
            }
            dacl.insert_ace(ACE {
                ace_flags: AceFlags::new(),
                value,
            });
        }
        skipped
    }
}

#[derive(Debug, Clone)]
pub struct DaclEntryArg {
    pub allow: AceType,
    pub sid: SID,
    pub mask: AccessMask,
}

impl FromStr for DaclEntryArg {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let components = s.split(':').collect::<Vec<_>>();
        if components.len() != 3 {
            return Err(
                "Invalid DACL entry format. Expected format: <allow|deny>:<SID>:<mask>".into(),
            );
        }

        let allow = match components[0].to_lowercase().as_str() {
            "allow" => AceType::AccessAllowed,
            "deny" => AceType::AccessDenied,
            _ => return Err("Invalid ACE type. Expected 'allow' or 'deny'".into()),
        };

        let sid = SID::from_str(components[1]).map_err(|e| format!("Invalid SID: {}", e))?;

        let mask_dword = u32::from_str_radix(components[2].trim_start_matches("0x"), 16)
            .map_err(|e| format!("Invalid mask: {} - requires a 32-bit hexadecimal value (for example: 101002ff)", e))?;
        let mask = AccessMask::from_bytes(mask_dword.to_le_bytes());

        Ok(DaclEntryArg { allow, sid, mask })
    }
}

#[maybe_async::maybe_async]
pub async fn security(
    cmd: &SecurityCmd,
    cli: &Cli,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    match &cmd.subcommand {
        SecuritySubCommand::Get(c) => get_security(c, cmd, cli).await,
        SecuritySubCommand::Set(c) => set_security(c, cmd, cli).await,
    }
}

#[maybe_async::maybe_async]
async fn open_resource(
    security_cmd: &SecurityCmd,
    cli: &Cli,
    access: FileAccessMask,
) -> std::result::Result<Resource, Box<dyn std::error::Error>> {
    let client = Client::new(cli.make_smb_client_config()?);

    if security_cmd.path.share().is_none() || security_cmd.path.share().unwrap().is_empty() {
        return Err("Specified path must include a share".into());
    }

    client
        .share_connect(
            &security_cmd.path,
            cli.username.as_ref(),
            cli.password.clone(),
        )
        .await?;
    let resource = client
        .create_file(
            &security_cmd.path,
            &FileCreateArgs::make_open_existing(access),
        )
        .await?;
    Ok(resource)
}

#[inline]
fn resource_handle(resource: &Resource) -> &ResourceHandle {
    match resource {
        Resource::File(f) => f.handle(),
        Resource::Directory(d) => d.handle(),
        Resource::Pipe(p) => p.handle(),
    }
}

#[maybe_async::maybe_async]
pub async fn get_security(
    cmd: &GetSecurityCmd,
    security_cmd: &SecurityCmd,
    cli: &Cli,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let access = FileAccessMask::new().with_read_control(true);
    let resource = open_resource(security_cmd, cli, access).await?;
    let resource_handle = resource_handle(&resource);

    let additional_info = AdditionalInfo::new().with_dacl_security_information(cmd.dacl);
    let security_info = resource_handle.query_security_info(additional_info).await?;

    log::info!("Security info for {}:", security_cmd.path);
    // TODO: pretty print
    log::info!("{:#?}", security_info);

    resource_handle.close().await?;
    Ok(())
}

#[maybe_async::maybe_async]
pub async fn set_security(
    cmd: &SetSecurityCmd,
    security_cmd: &SecurityCmd,
    cli: &Cli,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let write_dacl = !cmd.add_dacl.is_empty() || !cmd.remove_dacl.is_empty();

    let access = FileAccessMask::new()
        .with_read_control(true)
        .with_write_dacl(write_dacl);

    let resource = open_resource(security_cmd, cli, access).await?;
    let resource_handle = resource_handle(&resource);

    // Query only the required information ot perform the update
    let to_set = AdditionalInfo::new().with_dacl_security_information(write_dacl);

    if to_set.into_bytes().iter().all(|f| *f == 0u8) {
        log::debug!("No security information to set.");
        return Ok(());
    }

    let current_security_info = resource_handle.query_security_info(to_set).await?;
    log::debug!("Current security info: {:#?}", current_security_info);

    let mut new_security_info = current_security_info.clone();
    let mut skipped = 0;
    if write_dacl {
        let new_dacl = new_security_info.dacl.as_mut().ok_or_else(|| {
            log::error!("No DACL present on the object, cannot add entries");
            "No DACL present on the object"
        })?;

        skipped = cmd.apply_dacl(new_dacl);
    }

    log::debug!("New security info to set: {:#?}", new_security_info);
    resource_handle
        .set_security_info(new_security_info, to_set)
        .await?;
    resource_handle.close().await?;
    if skipped > 0 {
        return Err(format!(
            "{skipped} DACL entries were skipped because an ACE for their SID exists (use --force to overwrite)"
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID_A: &str = "S-1-5-21-1-2-3-1001";
    const SID_B: &str = "S-1-5-21-1-2-3-1002";

    fn sid(s: &str) -> SID {
        s.parse().unwrap()
    }

    fn mask(m: u32) -> AccessMask {
        AccessMask::from_bytes(m.to_le_bytes())
    }

    fn ace(allow: bool, sid_str: &str, m: u32, ace_flags: AceFlags) -> ACE {
        let inner = AccessAce {
            access_mask: mask(m),
            sid: sid(sid_str),
        };
        ACE {
            ace_flags,
            value: if allow {
                AceValue::AccessAllowed(inner)
            } else {
                AceValue::AccessDenied(inner)
            },
        }
    }

    /// SID A has two explicit ACEs (one of them inherit-only) and an
    /// inherited one; SID B has one explicit ACE.
    fn dacl() -> ACL {
        let mut dacl = ACL {
            acl_revision: AclRevision::Nt4,
            ace: vec![
                ace(false, SID_A, 0x1, AceFlags::new().with_inherit_only(true)),
                ace(true, SID_A, 0x2, AceFlags::new()),
                ace(true, SID_A, 0x4, AceFlags::new().with_inherited(true)),
                ace(true, SID_B, 0x8, AceFlags::new()),
            ],
        };
        dacl.order_aces();
        dacl
    }

    fn add_cmd(force: bool) -> SetSecurityCmd {
        SetSecurityCmd {
            add_dacl: vec![DaclEntryArg {
                allow: AceType::AccessAllowed,
                sid: sid(SID_A),
                mask: mask(0x10),
            }],
            remove_dacl: vec![],
            force,
        }
    }

    #[test]
    fn test_force_replaces_every_explicit_ace_for_sid() {
        let mut dacl = dacl();
        assert_eq!(add_cmd(true).apply_dacl(&mut dacl), 0);

        // The new ACE goes last among the explicit allow ACEs.
        let expected = ACL {
            acl_revision: AclRevision::Nt4,
            ace: vec![
                ace(true, SID_B, 0x8, AceFlags::new()),
                ace(true, SID_A, 0x10, AceFlags::new()),
                ace(true, SID_A, 0x4, AceFlags::new().with_inherited(true)),
            ],
        };
        assert_eq!(dacl, expected);
    }

    #[test]
    fn test_existing_sid_without_force_is_skipped() {
        let mut dacl = dacl();
        assert_eq!(add_cmd(false).apply_dacl(&mut dacl), 1);
        assert_eq!(dacl, self::dacl());
    }
}
