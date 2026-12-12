use binrw::prelude::*;
use maybe_async::*;

use crate::{ndr64::NDR64_SYNTAX_ID, pdu::DceRpcSyntaxId};
use smb_dtyp::make_guid;

pub const NDR32_SYNTAX_ID: DceRpcSyntaxId = DceRpcSyntaxId {
    uuid: make_guid!("8a885d04-1ceb-11c9-9fe8-08002b104860"),
    version: 2,
};

/// NDR transfer syntax for the agreed presentation context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferSyntax {
    Ndr64,
    Ndr32,
}

impl TransferSyntax {
    pub fn syntax_id(self) -> DceRpcSyntaxId {
        match self {
            Self::Ndr64 => NDR64_SYNTAX_ID,
            Self::Ndr32 => NDR32_SYNTAX_ID,
        }
    }
}

pub trait RpcInterface<T>
where
    T: BoundRpcConnection,
{
    const SYNTAX_ID: DceRpcSyntaxId;
    /// Supported transfer syntaxes in order of preference.
    const TRANSFER_SYNTAXES: &'static [TransferSyntax] = &[TransferSyntax::Ndr64];
    fn new(bound_pipe: T) -> Self;
}

pub trait RpcCall: for<'a> BinWrite<Args<'a> = ()> {
    const OPNUM: u16;
    type ResponseType: for<'b> BinRead<Args<'b> = ()>;
    fn serialize(&self) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(vec![]);
        self.write_le(&mut cursor).unwrap();
        cursor.into_inner()
    }

    fn deserialize(data: &[u8]) -> crate::Result<Self::ResponseType>
    where
        Self: Sized,
    {
        let mut cursor = std::io::Cursor::new(data);
        Self::ResponseType::read_le(&mut cursor)
            .map_err(crate::SmbRpcError::FailedToParseRpcResponse)
    }
}

#[maybe_async(AFIT)]
#[allow(async_fn_in_trait)]
pub trait BoundRpcConnection {
    fn transfer_syntax(&self) -> TransferSyntax {
        TransferSyntax::Ndr64
    }

    async fn send_receive<S>(&mut self, stub_input: S) -> crate::Result<S::ResponseType>
    where
        S: RpcCall,
    {
        let serialized_input = stub_input.serialize();
        let response = self.send_receive_raw(S::OPNUM, &serialized_input).await?;
        S::deserialize(&response)
    }

    async fn send_receive_raw(&mut self, opnum: u16, stub_input: &[u8]) -> crate::Result<Vec<u8>>;
}
