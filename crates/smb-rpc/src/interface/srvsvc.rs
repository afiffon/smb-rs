#![allow(unused_parens)]

use crate::{interface::*, pdu::DceRpcSyntaxId};
use smb_dtyp::make_guid;

use crate::ndr::*;
use binrw::prelude::*;
use maybe_async::maybe_async;

/// [SHARE_ENUM_STRUCT](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/79ee052e-e16b-4ec5-b4b7-e99777c26eca>)
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
struct ShareEnumStruct<const ALIGN: usize = NDR64_ALIGNMENT> {
    #[bw(calc = share_info.level().into())]
    level: NdrAlign<ShareInfoLevel, ALIGN>,
    #[bw(calc = NdrWord(share_info.level() as u64))]
    #[br(assert(union_switch.0 == *level as u64))]
    union_switch: NdrWord<ALIGN>,
    #[br(args(*level))]
    share_info: NdrAlign<ShareEnumUnion<ALIGN>, ALIGN>,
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

/// [`SHARE_ENUM_UNION`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/7894d7e4-bb82-419c-b431-0247c8ae4dfe>)
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
#[br(import(level: ShareInfoLevel))]
enum ShareEnumUnion<const ALIGN: usize> {
    #[br(pre_assert(level == ShareInfoLevel::Info0))]
    Info0(NdrPtr<ShareInfoContainer<NdrShareInfo0<ALIGN>, ALIGN>, ALIGN>),
    #[br(pre_assert(level == ShareInfoLevel::Info1))]
    Info1(NdrPtr<ShareInfoContainer<NdrShareInfo1<ALIGN>, ALIGN>, ALIGN>),
}

impl<const ALIGN: usize> ShareEnumUnion<ALIGN> {
    /// Returns the level of the share info contained in this union.
    pub fn level(&self) -> ShareInfoLevel {
        match self {
            ShareEnumUnion::Info0(_) => ShareInfoLevel::Info0,
            ShareEnumUnion::Info1(_) => ShareInfoLevel::Info1,
        }
    }
}

/// [`SHARE_INFO_1_CONTAINER`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/919abd5d-87d9-4ffa-b4b1-632a66053bc6>)
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
struct ShareInfoContainer<T, const ALIGN: usize = NDR64_ALIGNMENT>
where
    T: ShareInfo,
{
    #[bw(calc = (buffer.as_ref().map_or(0, |x| x.len() as u32)).into())]
    entries_read: NdrAlign<u32, ALIGN>,
    #[br(args(None, NdrPtrReadMode::NoArraySupport, (*entries_read as u64,)))]
    #[br(assert(buffer.as_ref().is_some() || *entries_read == 0))]
    buffer: NdrPtr<NdrArray<T, ALIGN, true>, ALIGN>,
}

trait ShareInfo:
    for<'a> BinRead<Args<'a> = (Option<&'a Self>,)>
    + for<'a> BinWrite<Args<'a> = (NdrPtrWriteStage,)>
    + Clone
    + PartialEq
    + Eq
    + 'static
{
}

/// [`SHARE_INFO_1`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/fc69f110-998d-4c16-9667-514e22fdd80b>)
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq, Clone)]
#[bw(import(stage: NdrPtrWriteStage))]
#[br(import(prev: Option<&Self>))]
pub struct NdrShareInfo1<const ALIGN: usize> {
    #[bw(args_raw(NdrPtrWriteArgs(stage, ())))]
    #[br(args(prev.map(|x| &x.netname), NdrPtrReadMode::WithArraySupport, ()))]
    pub netname: NdrPtr<NdrString<u16, 0, ALIGN>, ALIGN>,
    #[bw(if(stage == NdrPtrWriteStage::ArraySupportWriteRefId))]
    #[br(args(prev.map(|x| &**x.share_type)))]
    pub share_type: NdrArrayStructureElement<ShareType, ALIGN>,
    #[bw(args_raw(NdrPtrWriteArgs(stage, ())))]
    #[br(args(prev.map(|x| &x.remark), NdrPtrReadMode::WithArraySupport, ()))]
    pub remark: NdrPtr<NdrString<u16, 0, ALIGN>, ALIGN>,
}

/// [`SHARE_INFO_0`](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/73a25288-8086-4975-91a3-5cbee5b590cc>)
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq, Clone)]
#[bw(import(stage: NdrPtrWriteStage))]
#[br(import(prev: Option<&Self>))]
pub struct NdrShareInfo0<const ALIGN: usize> {
    #[bw(args_raw(NdrPtrWriteArgs(stage, ())))]
    #[br(args(prev.map(|x| &x.netname), NdrPtrReadMode::WithArraySupport, ()))]
    netname: NdrPtr<NdrString<u16, 0, ALIGN>, ALIGN>,
}

impl<const ALIGN: usize> ShareInfo for NdrShareInfo0<ALIGN> {}
impl<const ALIGN: usize> ShareInfo for NdrShareInfo1<ALIGN> {}

/// Level-0 share information in the public srvsvc interface.
pub type ShareInfo0 = NdrShareInfo0<NDR64_ALIGNMENT>;
/// Level-1 share information returned by share enumeration over either transfer syntax.
pub type ShareInfo1 = NdrShareInfo1<NDR64_ALIGNMENT>;

impl<const ALIGN: usize> NdrShareInfo1<ALIGN> {
    fn into_share_info(self) -> crate::Result<ShareInfo1> {
        let into_string = |ptr: NdrPtr<NdrString<u16, 0, ALIGN>, ALIGN>| {
            let Some(string) = ptr.into_value() else {
                return Ok(NdrPtr::from(None));
            };
            if string.data.last() != Some(&0) {
                return Err(crate::SmbRpcError::InvalidResponseData(
                    "NetrShareEnum returned an unterminated share string",
                ));
            }
            Ok(NdrString {
                data: string.data.value.into(),
            }
            .into())
        };
        Ok(ShareInfo1 {
            netname: into_string(self.netname)?,
            share_type: (**self.share_type).into(),
            remark: into_string(self.remark)?,
        })
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareKind {
    Disk = 0,
    PrintQ = 1,
    Device = 2,
    IPC = 3,
}

impl ShareKind {
    const fn from_bits(bits: u8) -> Self {
        // The field is two bits wide, and every bit pattern has a share kind.
        [Self::Disk, Self::PrintQ, Self::Device, Self::IPC][bits as usize]
    }

    const fn into_bits(self) -> u8 {
        self as u8
    }
}

/// Share types
///
/// [MS-SRVS](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/6069f8c0-c93f-43a0-a5b4-7ed447eb4b84>)
#[smb_dtyp::mbitfield(u32)]
pub struct ShareType {
    #[bits(2)]
    pub kind: ShareKind,
    #[bits(23)]
    __: u32,
    pub cluster_fs: bool,
    pub cluster_sofs: bool,
    pub cluster_dfs: bool,
    #[bits(2)]
    __: u8,
    pub temporary: bool,
    pub special: bool,
}

impl ShareType {
    /// Returns whether this is the windows IPC share (IPC$)
    pub fn is_win_ipc(&self) -> bool {
        self.kind() == ShareKind::IPC && self.special()
    }
}

// FYI: RPC top-level stub data is aligned to min(8, arg_size0, arg_size1, ...) bytes.
// DCE/RPC Chap. 12.3: RPC PDU Encodings/Alignment.

/// Input arguments for [NetrShareEnum](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/c4a98e7b-d416-439c-97bd-4d9f52f8ba52>)
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
struct NetrShareEnumIn<const ALIGN: usize = NDR64_ALIGNMENT> {
    server_name: NdrAlign<NdrPtr<NdrString<u16, 0, ALIGN>, ALIGN>, 4>,
    info_struct: NdrAlign<ShareEnumStruct<ALIGN>, 4>,
    preferred_maximum_length: NdrAlign<u32, 4>,
    resume_handle: NdrAlign<NdrPtr<u32, ALIGN>, 4>,
}

impl<const ALIGN: usize> NetrShareEnumIn<ALIGN> {
    fn new(server_name: &str, resume_handle: Option<u32>) -> Self {
        let server_name: NdrString<u16, 0, ALIGN> = server_name.parse().unwrap();
        Self {
            server_name: NdrPtr::from(server_name).into(),
            info_struct: ShareEnumStruct {
                share_info: ShareEnumUnion::Info1(NdrPtr::from(ShareInfoContainer {
                    buffer: NdrPtr::from(None),
                }))
                .into(),
            }
            .into(),
            preferred_maximum_length: u32::MAX.into(),
            resume_handle: NdrPtr::from(resume_handle).into(),
        }
    }
}

/// Return value and out params of [NetrShareEnum](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/c4a98e7b-d416-439c-97bd-4d9f52f8ba52>)
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
struct NetrShareEnumOut<const ALIGN: usize = NDR64_ALIGNMENT> {
    info_struct: NdrAlign<ShareEnumStruct<ALIGN>, 4>,
    total_entries: NdrAlign<u32, 4>,
    resume_handle: NdrAlign<NdrPtr<u32, ALIGN>, 4>,
    status: NdrAlign<u32, 4>,
}

impl<const ALIGN: usize> NetrShareEnumOut<ALIGN> {
    fn into_shares(self) -> crate::Result<Vec<ShareInfo1>> {
        if *self.status != 0 {
            return Err(crate::SmbRpcError::RemoteProcedureStatus(*self.status));
        }
        let ShareEnumUnion::Info1(container) = self.info_struct.value.share_info.value else {
            return Err(crate::SmbRpcError::InvalidResponseData(
                "NetrShareEnum returned an unexpected information level",
            ));
        };
        let container = container
            .into_value()
            .ok_or(crate::SmbRpcError::InvalidResponseData(
                "NetrShareEnum returned no container",
            ))?;
        let Some(array) = container.buffer.into_value() else {
            return Ok(Vec::new());
        };
        array
            .data
            .into_iter()
            .map(|share| share.value.into_share_info())
            .collect()
    }
}

impl<const ALIGN: usize> RpcCall for NetrShareEnumIn<ALIGN> {
    const OPNUM: u16 = 0xf;

    type ResponseType = NetrShareEnumOut<ALIGN>;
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
        match self.bound_pipe.transfer_syntax() {
            TransferSyntax::Ndr32 => {
                self.netr_share_enum_with::<NDR32_ALIGNMENT>(server_name, Some(0))
                    .await
            }
            TransferSyntax::Ndr64 => {
                self.netr_share_enum_with::<NDR64_ALIGNMENT>(server_name, None)
                    .await
            }
        }
    }

    #[maybe_async]
    async fn netr_share_enum_with<const ALIGN: usize>(
        &mut self,
        server_name: &str,
        resume_handle: Option<u32>,
    ) -> crate::Result<Vec<ShareInfo1>> {
        self.bound_pipe
            .send_receive(NetrShareEnumIn::<ALIGN>::new(server_name, resume_handle))
            .await?
            .into_shares()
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

    const TRANSFER_SYNTAXES: &'static [TransferSyntax] =
        &[TransferSyntax::Ndr64, TransferSyntax::Ndr32];

    fn new(bound_pipe: T) -> Self {
        SrvSvc { bound_pipe }
    }
}

#[cfg(test)]
mod test {
    use smb_tests::*;

    use super::*;

    #[test]
    fn share_kind_uses_all_two_bit_values() {
        for (kind, bits) in [
            (ShareKind::Disk, 0),
            (ShareKind::PrintQ, 1),
            (ShareKind::Device, 2),
            (ShareKind::IPC, 3),
        ] {
            assert_eq!(ShareType::new().with_kind(kind).into_bits(), bits);
            assert_eq!(ShareType::from_bits(bits).kind(), kind);
        }
    }

    test_binrw_read! {
        NetrShareEnumOut: share_enum_response(
            vec![
                share_info("ADMIN$", ShareType::new().with_special(true), "Remote Admin"),
                share_info("C$", ShareType::new().with_special(true), "Default share"),
                share_info("IPC$", ShareType::new().with_special(true).with_kind(ShareKind::IPC), "Remote IPC"),
                share_info("LocalAdminShare", ShareType::new(), ""),
                share_info("MyShare", ShareType::new(), ""),
                share_info("PublicShare", ShareType::new(), ""),
            ],
            None,
        ) => "010000000000000001000000000000000000020000000000060000000000000000000200000000000600000000000000000002000000000000000080000000000000020000000000000002000000000000000080000000000000020000000000000002000000000003000080000000000000020000000000000002000000000000000000000000000000020000000000000002000000000000000000000000000000020000000000000002000000000000000000000000000000020000000000070000000000000000000000000000000700000000000000410044004d0049004e002400000000000d0000000000000000000000000000000d00000000000000520065006d006f00740065002000410064006d0069006e00000000000000000003000000000000000000000000000000030000000000000043002400000000000e0000000000000000000000000000000e00000000000000440065006600610075006c007400200073006800610072006500000000000000050000000000000000000000000000000500000000000000490050004300240000000000000000000b0000000000000000000000000000000b00000000000000520065006d006f00740065002000490050004300000000001000000000000000000000000000000010000000000000004c006f00630061006c00410064006d0069006e0053006800610072006500000001000000000000000000000000000000010000000000000000000000000000000800000000000000000000000000000008000000000000004d00790053006800610072006500000001000000000000000000000000000000010000000000000000000000000000000c0000000000000000000000000000000c000000000000005000750062006c00690063005300680061007200650000000100000000000000000000000000000001000000000000000000000006000000000000000000000000000000"
    }

    test_binrw_write! {
        NetrShareEnumIn: NetrShareEnumIn::<NDR64_ALIGNMENT>::new(r"\\localhost", None) => "00000200000000000c0000000000000000000000000000000c000000000000005c005c006c006f00630061006c0068006f0073007400000001000000000000000100000000000000000002000000000000000000000000000000000000000000ffffffff000000000000000000000000"
    }

    type Ndr32ShareEnumIn = NetrShareEnumIn<NDR32_ALIGNMENT>;
    type Ndr32ShareEnumOut = NetrShareEnumOut<NDR32_ALIGNMENT>;

    // Captured on loopback with tcpdump during `smbutil view` against Samba 4.23.8.
    // Extracted from tshark's dcerpc.payload_stub_data_raw field for SRVSVC opnum 15.
    test_binrw_write! {
        Ndr32ShareEnumIn: Ndr32ShareEnumIn::new("127.0.0.1", Some(0)) => "
        010000000a000000000000000a0000003100320037002e0030002e00
        30002e00310000000100000001000000010000000000000000000000
        ffffffff0100000000000000
    "
    }

    test_binrw_read! {
        Ndr32ShareEnumOut: share_enum_response(
            vec![
                share_info("PublicShare", ShareType::new(), ""),
                share_info("MyShare", ShareType::new(), ""),
                share_info(
                    "IPC$",
                    ShareType::new().with_kind(ShareKind::IPC).with_special(true),
                    "IPC Service (Samba Server)",
                ),
            ],
            Some(0),
        ) => "
        01000000010000000c00020003000000100002000300000014000200
        00000000180002001c00020000000000200002002400020003000080
        280002000c000000000000000c0000005000750062006c0069006300
        53006800610072006500000001000000000000000100000000000000
        0800000000000000080000004d007900530068006100720065000000
        01000000000000000100000000000000050000000000000005000000
        4900500043002400000000001b000000000000001b00000049005000
        43002000530065007200760069006300650020002800530061006d00
        62006100200053006500720076006500720029000000000003000000
        2c0002000000000000000000
    "
    }

    fn share_enum_response<const ALIGN: usize>(
        shares: Vec<NdrShareInfo1<ALIGN>>,
        resume_handle: Option<u32>,
    ) -> NetrShareEnumOut<ALIGN> {
        NetrShareEnumOut {
            total_entries: (shares.len() as u32).into(),
            info_struct: ShareEnumStruct {
                share_info: ShareEnumUnion::Info1(NdrPtr::from(ShareInfoContainer {
                    buffer: NdrPtr::from(NdrArray::from(shares)),
                }))
                .into(),
            }
            .into(),
            resume_handle: NdrPtr::from(resume_handle).into(),
            status: 0.into(),
        }
    }

    fn share_info<const ALIGN: usize>(
        name: &str,
        share_type: ShareType,
        remark: &str,
    ) -> NdrShareInfo1<ALIGN> {
        NdrShareInfo1 {
            netname: name.parse::<NdrString<u16, 0, ALIGN>>().unwrap().into(),
            share_type: share_type.into(),
            remark: remark.parse::<NdrString<u16, 0, ALIGN>>().unwrap().into(),
        }
    }
}
