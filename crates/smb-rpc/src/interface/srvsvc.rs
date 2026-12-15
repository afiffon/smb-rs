use crate::{InvalidResponseData, interface::*, pdu::DceRpcSyntaxId};
use smb_dtyp::make_guid;

use crate::impl_ndr_leaf;
use crate::ndr::*;
use maybe_async::maybe_async;
use modular_bitfield::prelude::*;

/// [SHARE_ENUM_STRUCT](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/79ee052e-e16b-4ec5-b4b7-e99777c26eca>)
#[derive(Ndr, Debug, PartialEq, Eq)]
struct ShareEnumStruct {
    level: ShareInfoLevel,
    share_info: ShareEnumUnion,
}

impl ShareEnumStruct {
    fn new(share_info: ShareEnumUnion) -> Self {
        Self {
            level: share_info.level(),
            share_info,
        }
    }

    /// Returns the union, after checking that `level` selects its arm, as
    /// `[switch_is(Level)]` requires.
    fn into_union(self) -> Result<ShareEnumUnion, InvalidResponseData> {
        let union_level = self.share_info.level();
        if self.level != union_level {
            return Err(InvalidResponseData::ShareInfoLevelMismatch {
                level: self.level,
                union_level,
            });
        }
        Ok(self.share_info)
    }
}

#[binrw::binrw]
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
#[brw(repr(u32))]
pub enum ShareInfoLevel {
    Info0 = 0,
    Info1 = 1,
    Info2 = 2,
    Info501 = 501,
    Info502 = 502,
    Info503 = 503,
}

// `Level` is a DWORD in the IDL, not an NDR enum.
impl_ndr_leaf!(ShareInfoLevel => u32, ShareType => u32);

/// [`SHARE_ENUM_UNION`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/7894d7e4-bb82-419c-b431-0247c8ae4dfe>)
#[derive(Ndr, Debug, PartialEq, Eq)]
#[ndr(switch_type = u32)]
enum ShareEnumUnion {
    #[ndr(case = 0)]
    Info0(NdrPtr<ShareInfoContainer<ShareInfo0>>),
    #[ndr(case = 1)]
    Info1(NdrPtr<ShareInfoContainer<ShareInfo1>>),
}

impl ShareEnumUnion {
    /// Returns the level of the share info contained in this union.
    pub fn level(&self) -> ShareInfoLevel {
        match self {
            ShareEnumUnion::Info0(_) => ShareInfoLevel::Info0,
            ShareEnumUnion::Info1(_) => ShareInfoLevel::Info1,
        }
    }
}

/// [`SHARE_INFO_1_CONTAINER`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/919abd5d-87d9-4ffa-b4b1-632a66053bc6>)
#[derive(Ndr, Debug, PartialEq, Eq)]
struct ShareInfoContainer<T> {
    entries_read: u32,
    buffer: NdrPtr<NdrArray<T>>,
}

impl<T> ShareInfoContainer<T> {
    fn new(buffer: Option<Vec<T>>) -> Self {
        Self {
            entries_read: buffer.as_ref().map_or(0, |b| b.len() as u32),
            buffer: buffer.map(NdrArray::from).into(),
        }
    }

    /// Returns the entries, after checking that `entries_read` counts them,
    /// as `[size_is(EntriesRead)]` requires. A null buffer has no entries.
    fn into_entries(self) -> Result<Vec<T>, InvalidResponseData> {
        let entries = self.buffer.into_inner().map_or(vec![], |array| array.data);
        if entries.len() != self.entries_read as usize {
            return Err(InvalidResponseData::EntriesReadMismatch {
                entries_read: self.entries_read,
                decoded: entries.len(),
            });
        }
        Ok(entries)
    }
}

/// [`SHARE_INFO_1`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/fc69f110-998d-4c16-9667-514e22fdd80b>)
#[derive(Ndr, Debug, PartialEq, Eq, Clone)]
pub struct ShareInfo1 {
    pub netname: NdrPtr<NdrString<u16>>,
    pub share_type: ShareType,
    pub remark: NdrPtr<NdrString<u16>>,
}

/// [`SHARE_INFO_0`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/73a25288-8086-4975-91a3-5cbee5b590cc>)
#[derive(Ndr, Debug, PartialEq, Eq, Clone)]
pub struct ShareInfo0 {
    netname: NdrPtr<NdrString<u16>>,
}

#[derive(BitfieldSpecifier, Debug, Clone, Copy, PartialEq, Eq)]
#[bits = 2]
pub enum ShareKind {
    Disk = 0,
    PrintQ = 1,
    Device = 2,
    IPC = 3,
}

/// Share types
///
/// [MS-SRVS](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/6069f8c0-c93f-43a0-a5b4-7ed447eb4b84>)
#[smb_dtyp::mbitfield]
pub struct ShareType {
    pub kind: ShareKind,
    #[skip]
    __: B23,
    pub cluster_fs: bool,
    pub cluster_sofs: bool,
    pub cluster_dfs: bool,
    #[skip]
    __: B2,
    pub temporary: bool,
    pub special: bool,
}

impl ShareType {
    /// Returns whether this is the windows IPC share (IPC$)
    pub fn is_win_ipc(&self) -> bool {
        self.kind() == ShareKind::IPC && self.special()
    }
}

/// Input arguments for [NetrShareEnum](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/c4a98e7b-d416-439c-97bd-4d9f52f8ba52>)
///
/// `InfoStruct` is a `[ref]` pointer, so it has no referent ID on the wire.
#[derive(NdrParams, Debug, PartialEq, Eq)]
struct NetrShareEnumIn {
    server_name: NdrPtr<NdrString<u16>>,
    info_struct: ShareEnumStruct,
    prefered_maximum_length: u32,
    resume_handle: NdrPtr<u32>,
}

/// Return value and out params of [NetrShareEnum](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/c4a98e7b-d416-439c-97bd-4d9f52f8ba52>)
#[derive(NdrParams, Debug, PartialEq, Eq)]
struct NetrShareEnumOut {
    info_struct: ShareEnumStruct,
    total_entries: u32,
    resume_handle: NdrPtr<u32>,
    /// The return value, a WERROR: 0 on success.
    status: u32,
}

impl NetrShareEnumOut {
    /// Returns the shares of a reply to a level 1 request, after checking
    /// that the call succeeded.
    ///
    /// Any non-zero status is an error, ERROR_MORE_DATA included: the
    /// entries would be only part of the list, and resuming is not
    /// supported.
    fn into_level_1(self) -> Result<Vec<ShareInfo1>, InvalidResponseData> {
        if self.status != 0 {
            return Err(InvalidResponseData::ShareEnumFailed {
                status: self.status,
            });
        }
        match self.info_struct.into_union()? {
            ShareEnumUnion::Info1(container) => container
                .into_inner()
                .ok_or(InvalidResponseData::NullShareInfoContainer {
                    level: ShareInfoLevel::Info1,
                })?
                .into_entries(),
            other => Err(InvalidResponseData::UnexpectedShareInfoLevel {
                requested: ShareInfoLevel::Info1,
                returned: other.level(),
            }),
        }
    }
}

impl RpcCall for NetrShareEnumIn {
    const OPNUM: u16 = 0xf;

    type ResponseType = NetrShareEnumOut;
}

pub struct SrvSvc<T>
where
    T: BoundRpcConnection,
{
    bound_pipe: T,
}

impl<T> SrvSvc<T>
where
    T: BoundRpcConnection,
{
    #[maybe_async]
    pub async fn netr_share_enum(&mut self, server_name: &str) -> crate::Result<Vec<ShareInfo1>> {
        let input_struct = NetrShareEnumIn::level_1(server_name);
        let enum_result = self.bound_pipe.send_receive(input_struct).await?;
        Ok(enum_result.into_level_1()?)
    }
}

impl NetrShareEnumIn {
    /// A request for every share at info level 1.
    fn level_1(server_name: &str) -> Self {
        let server_name: NdrString<u16> = match server_name.parse() {
            Ok(s) => s,
            Err(e) => match e {},
        };
        Self {
            server_name: server_name.into(),
            info_struct: ShareEnumStruct::new(ShareEnumUnion::Info1(
                ShareInfoContainer::new(None).into(),
            )),
            prefered_maximum_length: u32::MAX,
            resume_handle: None.into(),
        }
    }
}

impl<T> super::base::RpcInterface<T> for SrvSvc<T>
where
    T: BoundRpcConnection,
{
    const SYNTAX_ID: DceRpcSyntaxId = DceRpcSyntaxId {
        uuid: make_guid!("4b324fc8-1670-01d3-1278-5a47bf6ee188"),
        version: 3,
    };

    fn new(bound_pipe: T) -> Self {
        SrvSvc { bound_pipe }
    }
}

#[cfg(test)]
mod test {
    use smb_tests::hex_to_u8_array;

    use super::*;

    fn share(name: &str, share_type: ShareType, remark: &str) -> ShareInfo1 {
        ShareInfo1 {
            netname: name.parse::<NdrString<u16>>().unwrap().into(),
            share_type,
            remark: remark.parse::<NdrString<u16>>().unwrap().into(),
        }
    }

    fn enum_out(shares: Vec<ShareInfo1>, resume_handle: Option<u32>) -> NetrShareEnumOut {
        NetrShareEnumOut {
            total_entries: shares.len() as u32,
            info_struct: ShareEnumStruct::new(ShareEnumUnion::Info1(
                ShareInfoContainer::new(Some(shares)).into(),
            )),
            resume_handle: resume_handle.into(),
            status: 0,
        }
    }

    fn ipc(remark: &str) -> ShareInfo1 {
        share(
            "IPC$",
            ShareType::new()
                .with_special(true)
                .with_kind(ShareKind::IPC),
            remark,
        )
    }

    /// NDR64, from a Windows server.
    const NDR64_ENUM_IN: &str = "00000200000000000c0000000000000000000000000000000c000000000000005c005c006c006f00630061006c0068006f0073007400000001000000000000000100000000000000000002000000000000000000000000000000000000000000ffffffff000000000000000000000000";
    const NDR64_ENUM_OUT: &str = "010000000000000001000000000000000000020000000000060000000000000000000200000000000600000000000000000002000000000000000080000000000000020000000000000002000000000000000080000000000000020000000000000002000000000003000080000000000000020000000000000002000000000000000000000000000000020000000000000002000000000000000000000000000000020000000000000002000000000000000000000000000000020000000000070000000000000000000000000000000700000000000000410044004d0049004e002400000000000d0000000000000000000000000000000d00000000000000520065006d006f00740065002000410064006d0069006e00000000000000000003000000000000000000000000000000030000000000000043002400000000000e0000000000000000000000000000000e00000000000000440065006600610075006c007400200073006800610072006500000000000000050000000000000000000000000000000500000000000000490050004300240000000000000000000b0000000000000000000000000000000b00000000000000520065006d006f00740065002000490050004300000000001000000000000000000000000000000010000000000000004c006f00630061006c00410064006d0069006e0053006800610072006500000001000000000000000000000000000000010000000000000000000000000000000800000000000000000000000000000008000000000000004d00790053006800610072006500000001000000000000000000000000000000010000000000000000000000000000000c0000000000000000000000000000000c000000000000005000750062006c00690063005300680061007200650000000100000000000000000000000000000001000000000000000000000006000000000000000000000000000000";

    /// NDR20, sniffed from `rpcclient -c 'netshareenumall 1' 127.0.0.1`
    /// against the Samba 4.23 test container.
    const NDR20_ENUM_IN: &str = "000002000a000000000000000a0000003100320037002e0030002e0030002e00310000000100000001000000040002000000000000000000ffffffff00000000";
    const NDR20_ENUM_OUT: &str = "010000000100000008000200030000000c0002000300000010000200000000001400020018000200000000001c0002002000020003000080240002000c000000000000000c0000005000750062006c0069006300530068006100720065000000010000000000000001000000000000000800000000000000080000004d007900530068006100720065000000010000000000000001000000000000000500000000000000050000004900500043002400000000001b000000000000001b0000004900500043002000530065007200760069006300650020002800530061006d00620061002000530065007200760065007200290000000000030000000000000000000000";
    /// NDR20, sniffed from `smbclient -L //localhost` against the same
    /// server: the reply carries a resume handle.
    const NDR20_ENUM_OUT_RESUME: &str = "01000000010000000c0002000300000010000200030000001400020000000000180002001c00020000000000200002002400020003000080280002000c000000000000000c0000005000750062006c0069006300530068006100720065000000010000000000000001000000000000000800000000000000080000004d007900530068006100720065000000010000000000000001000000000000000500000000000000050000004900500043002400000000001b000000000000001b0000004900500043002000530065007200760069006300650020002800530061006d00620061002000530065007200760065007200290000000000030000002c0002000000000000000000";

    /// NetrShareEnum level-1 response from Windows 11 (ARM64, 2026-12-14) in
    /// NDR20, captured with `smb-cli --rpc-syntax ndr20 info` against a local
    /// VM. Referent IDs go up by 4 from `0x20000`.
    const WINDOWS_NDR20_ENUM_OUT: &str = "01000000010000000000020006000000040002000600000008000200000000800c00020010000200000000801400020018000200030000801c00020020000200000000002400020028000200000000002c000200300002000000000034000200070000000000000007000000410044004d0049004e002400000000000d000000000000000d000000520065006d006f00740065002000410064006d0069006e000000000003000000000000000300000043002400000000000e000000000000000e000000440065006600610075006c00740020007300680061007200650000000500000000000000050000004900500043002400000000000b000000000000000b000000520065006d006f00740065002000490050004300000000001000000000000000100000004c006f00630061006c00410064006d0069006e00530068006100720065000000010000000000000001000000000000000800000000000000080000004d007900530068006100720065000000010000000000000001000000000000000c000000000000000c0000005000750062006c006900630053006800610072006500000001000000000000000100000000000000060000000000000000000000";

    fn samba_shares() -> Vec<ShareInfo1> {
        vec![
            share("PublicShare", ShareType::new(), ""),
            share("MyShare", ShareType::new(), ""),
            ipc("IPC Service (Samba Server)"),
        ]
    }

    /// Decodes `hex` with the DWORD at byte `offset` replaced by `value`.
    fn altered(hex: &str, syntax: NdrSyntax, offset: usize, value: u32) -> NetrShareEnumOut {
        let mut bytes = hex_to_u8_array!(hex);
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        NetrShareEnumIn::deserialize(&bytes, syntax).unwrap()
    }

    /// The WERROR is the last 4 bytes of the stub.
    fn with_status(hex: &str, syntax: NdrSyntax, status: u32) -> NetrShareEnumOut {
        altered(hex, syntax, hex.len() / 2 - 4, status)
    }

    #[test]
    fn netr_share_enum_out_rejects_inconsistent_replies() {
        const ERROR_MORE_DATA: u32 = 234;
        const ERROR_ACCESS_DENIED: u32 = 5;
        let cases = [
            (
                "NDR64 ERROR_MORE_DATA",
                with_status(NDR64_ENUM_OUT, NdrSyntax::Ndr64, ERROR_MORE_DATA),
                InvalidResponseData::ShareEnumFailed {
                    status: ERROR_MORE_DATA,
                },
            ),
            (
                "NDR20 ERROR_ACCESS_DENIED",
                with_status(NDR20_ENUM_OUT, NdrSyntax::Ndr20, ERROR_ACCESS_DENIED),
                InvalidResponseData::ShareEnumFailed {
                    status: ERROR_ACCESS_DENIED,
                },
            ),
            (
                "outer level 0, union arm 1",
                altered(NDR64_ENUM_OUT, NdrSyntax::Ndr64, 0, 0),
                InvalidResponseData::ShareInfoLevelMismatch {
                    level: ShareInfoLevel::Info0,
                    union_level: ShareInfoLevel::Info1,
                },
            ),
            (
                "NDR64 EntriesRead 7 for 6 shares",
                altered(NDR64_ENUM_OUT, NdrSyntax::Ndr64, 24, 7),
                InvalidResponseData::EntriesReadMismatch {
                    entries_read: 7,
                    decoded: 6,
                },
            ),
            (
                "NDR20 EntriesRead 4 for 3 shares",
                altered(NDR20_ENUM_OUT, NdrSyntax::Ndr20, 12, 4),
                InvalidResponseData::EntriesReadMismatch {
                    entries_read: 4,
                    decoded: 3,
                },
            ),
        ];
        for (name, reply, expected) in cases {
            assert_eq!(reply.into_level_1(), Err(expected), "{name}");
        }
    }

    #[test]
    fn netr_share_enum_in() {
        let cases = [
            (NdrSyntax::Ndr64, r"\\localhost", NDR64_ENUM_IN),
            (NdrSyntax::Ndr20, "127.0.0.1", NDR20_ENUM_IN),
        ];
        for (syntax, server, hex) in cases {
            let request = NetrShareEnumIn::level_1(server);
            let bytes = hex_to_u8_array!(hex);
            assert_eq!(request.serialize(syntax).unwrap(), bytes, "{syntax:?}");
            assert_eq!(
                NetrShareEnumIn::from_bytes(&bytes, syntax).unwrap(),
                request
            );
        }
    }

    #[test]
    fn netr_share_enum_out() {
        let windows_shares = vec![
            share(
                "ADMIN$",
                ShareType::new().with_special(true),
                "Remote Admin",
            ),
            share("C$", ShareType::new().with_special(true), "Default share"),
            ipc("Remote IPC"),
            share("LocalAdminShare", ShareType::new(), ""),
            share("MyShare", ShareType::new(), ""),
            share("PublicShare", ShareType::new(), ""),
        ];
        let cases = [
            (
                NdrSyntax::Ndr64,
                NDR64_ENUM_OUT,
                windows_shares.clone(),
                None,
            ),
            (
                NdrSyntax::Ndr20,
                WINDOWS_NDR20_ENUM_OUT,
                windows_shares,
                None,
            ),
            (NdrSyntax::Ndr20, NDR20_ENUM_OUT, samba_shares(), None),
            (
                NdrSyntax::Ndr20,
                NDR20_ENUM_OUT_RESUME,
                samba_shares(),
                Some(0),
            ),
        ];
        for (syntax, hex, shares, resume_handle) in cases {
            let parsed = NetrShareEnumIn::deserialize(&hex_to_u8_array!(hex), syntax).unwrap();
            assert_eq!(
                parsed,
                enum_out(shares.clone(), resume_handle),
                "{syntax:?}"
            );
            assert_eq!(parsed.into_level_1(), Ok(shares), "{syntax:?}");
        }
    }
}
