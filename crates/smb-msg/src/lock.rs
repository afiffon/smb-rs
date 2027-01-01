//! Classic Lock request & response.

use super::FileId;
use binrw::prelude::*;
use modular_bitfield::prelude::*;
use smb_msg_derive::*;

/// SMB2 LOCK Request packet used to lock or unlock portions of a file.
/// Multiple segments of the file can be affected with a single request,
/// but they all must be within the same file.
///
/// Reference: MS-SMB2 2.2.26
#[smb_request(size = 48)]
pub struct LockRequest {
    /// Number of SMB2_LOCK_ELEMENT structures in the locks array.
    /// Must be greater than or equal to 1.
    #[bw(try_calc = locks.len().try_into())]
    #[br(temp)]
    lock_count: u16,
    /// Lock sequence information for the request.
    pub lock_sequence: LockSequence,
    /// File identifier on which to perform the byte range locks or unlocks.
    pub file_id: FileId,
    /// Array of lock elements defining the ranges to be locked or unlocked.
    #[br(count = lock_count)]
    pub locks: Vec<LockElement>,
}

/// Lock sequence information containing sequence number and index.
/// In SMB 2.0.2 dialect, this field is unused and must be reserved.
/// In all other dialects, contains sequence number and index fields.
///
/// Reference: MS-SMB2 2.2.26
#[smb_dtyp::mbitfield]
pub struct LockSequence {
    /// 4-bit integer value containing the lock sequence number.
    pub number: B4,
    /// 28-bit integer value that must contain a value from 0 to 64, where 0 is reserved.
    pub index: B28,
}

/// SMB2_LOCK_ELEMENT structure used to indicate segments of files
/// that are locked or unlocked in SMB2 LOCK requests.
///
/// Reference: MS-SMB2 2.2.26.1
#[smb_request_binrw]
pub struct LockElement {
    /// Starting offset in bytes from where the range being locked or unlocked starts.
    pub offset: u64,
    /// Length in bytes of the range being locked or unlocked.
    pub length: u64,
    /// Flags describing how the range is being locked or unlocked and how to process the operation.
    pub flags: LockFlag,
    reserved: u32,
}

/// Lock flags describing how the range is being locked or unlocked.
/// Valid combinations are: shared lock, exclusive lock, unlock,
/// or any of shared/exclusive combined with fail_immediately.
///
/// Reference: MS-SMB2 2.2.26.1
#[smb_dtyp::mbitfield]
pub struct LockFlag {
    /// Range must be locked shared, allowing other opens to read or take shared locks.
    /// Other opens must not be allowed to write within the range.
    pub shared: bool,
    /// Range must be locked exclusive, not allowing other opens to read, write, or lock within the range.
    pub exclusive: bool,
    /// Range must be unlocked from a previous lock. Unlock range must be identical to lock range.
    pub unlock: bool,
    #[skip]
    __: bool,
    /// Lock operation must fail immediately if it conflicts with an existing lock,
    /// instead of waiting for the range to become available (`SMB2_LOCKFLAG_FAIL_IMMEDIATELY`, 0x10).
    pub fail_immediately: bool,
    #[skip]
    __: B27,
}

/// SMB2 LOCK Response packet sent by the server in response to an SMB2 LOCK Request.
///
/// Reference: MS-SMB2 2.2.27
#[smb_response(size = 4)]
#[derive(Default)]
pub struct LockResponse {
    reserved: u16,
}

#[cfg(test)]
mod tests {
    use crate::*;

    use super::*;

    const FILE_ID_A: [u8; 16] = [
        0xfc, 0xc7, 0x65, 0x3f, 0x00, 0x00, 0x00, 0x00, 0xb3, 0xd2, 0x9d, 0x12, 0x00, 0x00, 0x00,
        0x00,
    ];
    const FILE_ID_B: [u8; 16] = [
        0x24, 0x37, 0x7b, 0x07, 0x00, 0x00, 0x00, 0x00, 0x11, 0x8d, 0x3a, 0x68, 0x00, 0x00, 0x00,
        0x00,
    ];

    // LOCK requests that smb-rs sent to Samba 4.22.11 (SMB 3.1.1) on two opens of one
    // file, captured with tcpdump; tshark decodes each Flags value as named below.
    // Open A held the exclusive lock, so Samba failed open B's exclusive
    // fail-immediately lock at once with STATUS_LOCK_NOT_GRANTED, and granted the
    // shared one on another range.

    // Flags 0x2: Exclusive.
    test_request! {
        exclusive: Lock {
            lock_sequence: LockSequence::new(),
            file_id: FILE_ID_A.into(),
            locks: vec![LockElement {
                offset: 0,
                length: 100,
                flags: LockFlag::new().with_exclusive(true),
            }],
        } => "3000010000000000fcc7653f00000000b3d29d1200000000000000000000000064000000000000000200000000000000"
    }

    // Flags 0x12: Exclusive, Fail Immediately.
    test_request! {
        exclusive_fail_immediately: Lock {
            lock_sequence: LockSequence::new(),
            file_id: FILE_ID_B.into(),
            locks: vec![LockElement {
                offset: 0,
                length: 100,
                flags: LockFlag::new().with_exclusive(true).with_fail_immediately(true),
            }],
        } => "300001000000000024377b0700000000118d3a6800000000000000000000000064000000000000001200000000000000"
    }

    // Flags 0x11: Shared, Fail Immediately.
    test_request! {
        shared_fail_immediately: Lock {
            lock_sequence: LockSequence::new(),
            file_id: FILE_ID_B.into(),
            locks: vec![LockElement {
                offset: 200,
                length: 50,
                flags: LockFlag::new().with_shared(true).with_fail_immediately(true),
            }],
        } => "300001000000000024377b0700000000118d3a6800000000c80000000000000032000000000000001100000000000000"
    }

    // Flags 0x4: Unlock.
    test_request! {
        unlock: Lock {
            lock_sequence: LockSequence::new(),
            file_id: FILE_ID_B.into(),
            locks: vec![LockElement {
                offset: 200,
                length: 50,
                flags: LockFlag::new().with_unlock(true),
            }],
        } => "300001000000000024377b0700000000118d3a6800000000c80000000000000032000000000000000400000000000000"
    }
}
