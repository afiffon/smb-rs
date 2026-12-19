use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

/// A buffer in an IoVec, either owned or shared.
///
/// This implements Deref to `&[u8]` for easy access to the underlying data.
///
/// DerefMut is also implemented. Calling it on a Shared buffer copies the data
/// into a new Owned buffer first (copy-on-write, like [`std::borrow::Cow::to_mut`]),
/// so the mutation never shows through other clones of the [`Arc`].
#[derive(Debug, Clone)]
pub enum IoVecBuf {
    Owned(Vec<u8>),
    Shared(Arc<[u8]>),
}

impl Deref for IoVecBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        match self {
            IoVecBuf::Owned(v) => v.as_slice(),
            IoVecBuf::Shared(v) => v.as_ref(),
        }
    }
}

impl DerefMut for IoVecBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            IoVecBuf::Owned(v) => v.as_mut_slice(),
            IoVecBuf::Shared(v) => {
                *self = IoVecBuf::Owned(v.to_vec());
                match self {
                    IoVecBuf::Owned(v) => v.as_mut_slice(),
                    IoVecBuf::Shared(_) => unreachable!("the buffer was just made Owned"),
                }
            }
        }
    }
}

impl From<Vec<u8>> for IoVecBuf {
    fn from(v: Vec<u8>) -> Self {
        IoVecBuf::Owned(v)
    }
}

impl From<Arc<[u8]>> for IoVecBuf {
    fn from(v: Arc<[u8]>) -> Self {
        IoVecBuf::Shared(v)
    }
}

/// A vector of buffers for zero-copy I/O operations.
#[derive(Debug, Clone, Default)]
pub struct IoVec(Vec<IoVecBuf>);

impl IoVec {
    /// Returns the total size of all buffers in the IoVec (in bytes).
    pub fn total_size(&self) -> usize {
        self.0.iter().map(|buf| buf.len()).sum()
    }

    /// Inserts a new owned buffer to the IoVec, and returns a mutable reference to it.
    ///
    /// # Panics
    ///
    /// Panics if `at > len`, like [`Vec::insert`]. Use [`IoVec::add_owned`] to append.
    pub fn insert_owned(&mut self, at: usize, buf: Vec<u8>) -> &mut Vec<u8> {
        self.0.insert(at, IoVecBuf::Owned(buf));
        match &mut self.0[at] {
            IoVecBuf::Owned(v) => v,
            IoVecBuf::Shared(_) => unreachable!("an Owned buffer was just inserted at this index"),
        }
    }

    /// Adds a new owned buffer to the end of the IoVec, and returns a mutable reference to it.
    pub fn add_owned(&mut self, buf: Vec<u8>) -> &mut Vec<u8> {
        self.insert_owned(self.0.len(), buf)
    }

    /// Inserts a new shared buffer to the IoVec, and returns a reference to it.
    ///
    /// # Panics
    ///
    /// Panics if `at > len`, like [`Vec::insert`]. Use [`IoVec::add_shared`] to append.
    pub fn insert_shared(&mut self, at: usize, buf: Arc<[u8]>) -> &Arc<[u8]> {
        self.0.insert(at, IoVecBuf::Shared(buf));
        match &self.0[at] {
            IoVecBuf::Shared(v) => v,
            IoVecBuf::Owned(_) => unreachable!("a Shared buffer was just inserted at this index"),
        }
    }

    /// Adds a new shared buffer to the end of the IoVec, and returns a reference to it.
    pub fn add_shared(&mut self, buf: Arc<[u8]>) -> &Arc<[u8]> {
        self.insert_shared(self.0.len(), buf)
    }

    /// Consolidates all buffers into a single owned buffer,
    /// and puts it in the IoVec, replacing all previous buffers.
    pub fn consolidate(&mut self) -> &mut Vec<u8> {
        let mut consolidated = Vec::with_capacity(self.total_size());
        for buf in self.0.iter() {
            consolidated.extend_from_slice(buf);
        }
        self.0.clear();
        self.add_owned(consolidated)
    }
}

impl From<Vec<IoVecBuf>> for IoVec {
    fn from(v: Vec<IoVecBuf>) -> Self {
        Self(v)
    }
}

impl From<IoVecBuf> for IoVec {
    fn from(v: IoVecBuf) -> Self {
        Self(vec![v])
    }
}

impl From<Vec<u8>> for IoVec {
    fn from(v: Vec<u8>) -> Self {
        Self(vec![IoVecBuf::Owned(v)])
    }
}

impl From<Vec<Vec<u8>>> for IoVec {
    fn from(v: Vec<Vec<u8>>) -> Self {
        Self(v.into_iter().map(IoVecBuf::Owned).collect())
    }
}

impl Deref for IoVec {
    type Target = [IoVecBuf];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for IoVec {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deref_mut_on_shared_copies_on_write() {
        let original: Arc<[u8]> = Arc::from(vec![1u8, 2, 3]);
        let mut buf = IoVecBuf::Shared(original.clone());

        buf[0] = 9;

        assert_eq!(&*buf, &[9, 2, 3]);
        assert!(matches!(buf, IoVecBuf::Owned(_)));
        assert_eq!(&*original, &[1, 2, 3]);
    }

    #[test]
    fn insert_returns_inserted_buffer() {
        let mut iovec = IoVec::default();
        iovec.add_owned(vec![3]);
        iovec.insert_owned(0, vec![1]).push(10);
        let shared: Arc<[u8]> = Arc::from(vec![2u8]);
        assert_eq!(&**iovec.insert_shared(1, shared.clone()), &[2]);

        let bufs: Vec<&[u8]> = iovec.iter().map(|b| &**b).collect();
        assert_eq!(bufs, vec![&[1u8, 10][..], &[2], &[3]]);
        assert!(matches!(iovec[1], IoVecBuf::Shared(_)));
    }

    /// The buffers of `iovec`, as slices.
    fn contents(iovec: &IoVec) -> Vec<&[u8]> {
        iovec.iter().map(|b| &**b).collect()
    }

    fn shared(bytes: &[u8]) -> Arc<[u8]> {
        Arc::from(bytes.to_vec())
    }

    #[test]
    fn total_size_sums_every_buffer() {
        assert_eq!(IoVec::default().total_size(), 0);

        let mut iovec = IoVec::default();
        iovec.add_owned(vec![1, 2]);
        iovec.add_shared(shared(&[3, 4, 5]));
        iovec.add_owned(vec![]);
        assert_eq!(iovec.total_size(), 5);
    }

    #[test]
    fn add_returns_the_pushed_buffer() {
        let mut iovec = IoVec::default();
        iovec.add_owned(vec![1]).push(2);
        let buf = shared(&[3]);
        assert!(Arc::ptr_eq(iovec.add_shared(buf.clone()), &buf));

        assert_eq!(contents(&iovec), vec![&[1u8, 2][..], &[3]]);
    }

    /// Mixed buffers become one Owned buffer with their bytes in order, allocated once.
    #[test]
    fn consolidate_joins_buffers_in_order() {
        let mut iovec = IoVec::from(vec![vec![1u8, 2], vec![]]);
        iovec.add_shared(shared(&[3, 4]));
        iovec.add_owned(vec![5]);

        let consolidated = iovec.consolidate();
        assert_eq!(consolidated, &[1, 2, 3, 4, 5]);
        assert_eq!(consolidated.capacity(), 5);
        assert_eq!(iovec.len(), 1);
        assert!(matches!(iovec[0], IoVecBuf::Owned(_)));
    }

    #[test]
    fn consolidate_on_empty_is_one_empty_buffer() {
        let mut iovec = IoVec::default();
        assert!(iovec.consolidate().is_empty());
        assert_eq!(iovec.len(), 1);
        assert_eq!(iovec.total_size(), 0);
    }

    #[test]
    fn from_impls_keep_buffers_and_kinds() {
        let iovec = IoVec::from(vec![1u8, 2]);
        assert_eq!(contents(&iovec), vec![&[1u8, 2][..]]);
        assert!(matches!(iovec[0], IoVecBuf::Owned(_)));

        let iovec = IoVec::from(vec![vec![1u8], vec![2, 3]]);
        assert_eq!(contents(&iovec), vec![&[1u8][..], &[2, 3]]);

        let iovec = IoVec::from(IoVecBuf::from(shared(&[4])));
        assert!(matches!(iovec[0], IoVecBuf::Shared(_)));

        let iovec = IoVec::from(vec![
            IoVecBuf::from(vec![5u8]),
            IoVecBuf::from(shared(&[6])),
        ]);
        assert_eq!(contents(&iovec), vec![&[5u8][..], &[6]]);
        assert!(matches!(iovec[0], IoVecBuf::Owned(_)));
        assert!(matches!(iovec[1], IoVecBuf::Shared(_)));
    }

    /// `IoVec` derefs to its buffers, and an Owned buffer is changed in place.
    #[test]
    fn deref_mut_reaches_owned_buffers() {
        let mut iovec = IoVec::from(vec![vec![1u8, 2], vec![3]]);
        for buf in iovec.iter_mut() {
            buf[0] += 10;
        }
        iovec.swap(0, 1);
        assert_eq!(contents(&iovec), vec![&[13u8][..], &[11, 2]]);
        assert!(iovec.iter().all(|b| matches!(b, IoVecBuf::Owned(_))));
    }

    /// Cloning a Shared buffer, or an `IoVec` holding one, shares the bytes.
    #[test]
    fn clone_of_shared_shares_the_arc() {
        let original = shared(&[1, 2]);
        let mut iovec = IoVec::default();
        iovec.add_shared(original.clone());

        let cloned = iovec.clone();
        match (&iovec[0], &cloned[0]) {
            (IoVecBuf::Shared(a), IoVecBuf::Shared(b)) => {
                assert!(Arc::ptr_eq(a, b));
                assert!(Arc::ptr_eq(a, &original));
            }
            other => panic!("expected two Shared buffers, got {other:?}"),
        }
    }
}
