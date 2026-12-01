//! Exercise the raw pipe API against a DCE/RPC pipe.
mod common;

use common::make_server_connection;
use smb::PipeRpcConnection;
use smb_rpc::{
    interface::{RpcInterface, SrvSvc},
    pdu::*,
};

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn raw_pipe_reads_reassemble_a_message_from_small_buffers() -> smb::Result<()> {
    let (client, path) = make_server_connection("IPC$", None).await?;
    let pipe = client.open_pipe(path.server(), "srvsvc").await?;
    let empty_read = pipe.read(&mut []).await?;
    assert_eq!(empty_read, 0);
    let empty_write = pipe.write(&[]).await?;
    assert_eq!(empty_write, 0);

    // Bind with NDR32, which is supported by the Samba CI service too.
    let bind = DceRpcCoRequestPkt::new(
        DcRpcCoPktBind {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0,
            context_elements: vec![DcRpcCoPktBindContextElement {
                context_id: 0,
                abstract_syntax: SrvSvc::<PipeRpcConnection>::SYNTAX_ID,
                transfer_syntaxes: vec![DceRpcSyntaxId {
                    uuid: smb_dtyp::make_guid!("8a885d04-1ceb-11c9-9fe8-08002b104860"),
                    version: 2,
                }],
            }],
        }
        .into(),
        2,
        DceRpcCoPktFlags::new()
            .with_first_frag(true)
            .with_last_frag(true),
        PipeRpcConnection::PACKED_DREP,
    );
    let request: Vec<u8> = bind.try_into()?;
    let written = pipe.write(&request).await?;
    assert_eq!(written, request.len());

    // Reassemble the reply from small buffers rather than assuming one READ
    // returns an entire RPC packet.
    let mut header = [0; DceRpcCoResponsePkt::COMMON_SIZE_BYTES];
    let mut filled = 0;
    while filled < header.len() {
        let count = pipe.read(&mut header[filled..]).await?;
        assert!(count > 0);
        filled += count;
    }
    let fragment_length = u16::from_le_bytes([header[8], header[9]]) as usize;
    assert!(fragment_length > header.len());
    let mut response = header.to_vec();
    while response.len() < fragment_length {
        let mut chunk = [0; 7];
        let remaining = (fragment_length - response.len()).min(chunk.len());
        let count = pipe.read(&mut chunk[..remaining]).await?;
        assert!(count > 0);
        response.extend_from_slice(&chunk[..count]);
    }
    let response = DceRpcCoResponsePkt::try_from(response.as_slice())?;
    assert_eq!(response.call_id(), 2);
    assert!(matches!(
        response.content(),
        DcRpcCoPktResponseContent::BindAck(_)
    ));
    pipe.close().await?;
    Ok(())
}
