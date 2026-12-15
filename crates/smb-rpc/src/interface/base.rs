use maybe_async::*;

use crate::{
    ndr::{NdrParams, NdrSyntax},
    pdu::DceRpcSyntaxId,
};

pub trait RpcInterface<T>
where
    T: BoundRpcConnection,
{
    const SYNTAX_ID: DceRpcSyntaxId;
    fn new(bound_pipe: T) -> Self;
}

/// An RPC operation: its input parameters, with the operation number and
/// the type of its output parameters.
pub trait RpcCall: NdrParams {
    const OPNUM: u16;
    type ResponseType: NdrParams;

    fn serialize(&self, syntax: NdrSyntax) -> crate::Result<Vec<u8>> {
        self.to_bytes(syntax)
            .map_err(crate::SmbRpcError::EncodeStub)
    }

    fn deserialize(data: &[u8], syntax: NdrSyntax) -> crate::Result<Self::ResponseType> {
        Self::ResponseType::from_bytes(data, syntax).map_err(crate::SmbRpcError::ParseStub)
    }
}

#[maybe_async(AFIT)]
#[allow(async_fn_in_trait)]
pub trait BoundRpcConnection {
    /// The transfer syntax the server accepted at bind time.
    fn syntax(&self) -> NdrSyntax;

    async fn send_receive<S>(&mut self, stub_input: S) -> crate::Result<S::ResponseType>
    where
        S: RpcCall,
    {
        let syntax = self.syntax();
        let serialized_input = stub_input.serialize(syntax)?;
        let response = self.send_receive_raw(S::OPNUM, &serialized_input).await?;
        S::deserialize(&response, syntax)
    }

    async fn send_receive_raw(&mut self, opnum: u16, stub_input: &[u8]) -> crate::Result<Vec<u8>>;
}
