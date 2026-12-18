//! Implements (de)compression logic.
use binrw::prelude::*;
#[cfg(feature = "compress_lz4")]
use lz4_flex;
use smb_msg::*;
#[cfg(feature = "compress_pattern_v1")]
use std::io::Cursor;
use thiserror::Error;

/// The largest decompressed message the client accepts.
///
/// A compressed message carries its decompressed size (`OriginalCompressedSegmentSize`,
/// MS-SMB2 2.2.42.1 and 2.2.42.2) as a 32-bit value chosen by the server, so it must be
/// bounded before the client allocates for it. MS-SMB2 3.3.5.2.1.2 bounds it on the server
/// by the negotiated MaxReadSize, MaxWriteSize and MaxTransactSize, but on the client those
/// values are also chosen by the server, so they bound nothing. Instead, use the largest
/// message the Direct TCP and QUIC framing can carry uncompressed: its length field is
/// 24 bits (MS-SMB2 2.1).
const MAX_DECOMPRESSED_SIZE: usize = smb_transport::SmbTcpMessageHeader::MAX_LENGTH as usize;

/// An append-only output buffer for decompression that never grows past its limit.
///
/// Every append checks the limit before it allocates, so sizes chosen by the server can't
/// make the client allocate more than the message declared.
struct BoundedOutput {
    data: Vec<u8>,
    limit: usize,
}

impl BoundedOutput {
    /// An empty buffer that may grow to `limit` bytes.
    fn new(limit: usize) -> Self {
        BoundedOutput {
            data: Vec::new(),
            limit,
        }
    }

    /// An empty buffer for a message that declares `original_size` decompressed bytes,
    /// with room for all of them. Fails if that is more than [`MAX_DECOMPRESSED_SIZE`].
    fn for_message(original_size: usize) -> Result<Self, CompressionError> {
        let mut out = Self::new(MAX_DECOMPRESSED_SIZE);
        out.reserve(original_size)?;
        out.limit = original_size;
        Ok(out)
    }

    fn len(&self) -> usize {
        self.data.len()
    }

    /// Checks that `additional` more bytes fit within the limit, and reserves them.
    fn reserve(&mut self, additional: usize) -> Result<(), CompressionError> {
        let size = self.data.len().saturating_add(additional);
        if size > self.limit {
            return Err(CompressionError::DecompressedSizeExceedsLimit {
                size,
                limit: self.limit,
            });
        }
        self.data.reserve(additional);
        Ok(())
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), CompressionError> {
        self.reserve(bytes.len())?;
        self.data.extend_from_slice(bytes);
        Ok(())
    }

    /// Appends `count` copies of `byte`.
    #[cfg(feature = "compress_pattern_v1")]
    fn extend_repeat(&mut self, byte: u8, count: usize) -> Result<(), CompressionError> {
        self.reserve(count)?;
        self.data.resize(self.data.len() + count, byte);
        Ok(())
    }

    /// Appends `count` zero bytes and returns them, to be filled in.
    #[cfg(feature = "compress_lz4")]
    fn extend_zeroed(&mut self, count: usize) -> Result<&mut [u8], CompressionError> {
        self.reserve(count)?;
        let start = self.data.len();
        self.data.resize(start + count, 0);
        Ok(&mut self.data[start..])
    }

    fn into_vec(self) -> Vec<u8> {
        self.data
    }
}

/// Use this struct to decompress a compressed, received message.
#[derive(Debug)]
pub struct Decompressor {
    caps: CompressionCapabilities,
}

impl Decompressor {
    pub fn new(caps: &CompressionCapabilities) -> Decompressor {
        Decompressor { caps: caps.clone() }
    }

    /// Decompresses a received message.
    ///
    /// The decompressed bytes must be a plain SMB2 message: a compressed
    /// or encrypted message nested in a compressed one is rejected
    /// with [`CompressionError::InvalidDecompressedMessage`].
    pub fn decompress(
        &self,
        original: &CompressedMessage,
    ) -> Result<(PlainResponse, Vec<u8>), CompressionError> {
        let method: Box<dyn CompressionMethod> = match original {
            CompressedMessage::Unchained(_) => Box::new(UnchainedCompression),
            CompressedMessage::Chained(_) => {
                if self.caps.flags.chained() {
                    Box::new(ChainedCompression)
                } else {
                    return Err(CompressionError::UnsupportedCompressionMethod);
                }
            }
        };
        let bytes = method.decompress(original)?;
        let mut cursor = std::io::Cursor::new(&bytes);
        Ok((
            PlainResponse::read(&mut cursor)
                .map_err(|_| CompressionError::InvalidDecompressedMessage)?,
            bytes,
        ))
    }
}

#[derive(Debug)]
pub struct Compressor {
    caps: CompressionCapabilities,
}

impl Compressor {
    pub fn new(caps: &CompressionCapabilities) -> Compressor {
        Compressor { caps: caps.clone() }
    }

    pub fn compress(&self, bytes: &[u8]) -> crate::Result<CompressedMessage> {
        // TODO: Add Chained.
        Ok(UnchainedCompression.compress(bytes, &self.caps.compression_algorithms)?)
    }
}

/// This trait describes a (de)compression method, not a specific algorithm.
///
/// A method can be chained or unchained, and this makes an easy abstraction for the decompression logic.
/// See [self::UnchainedCompression] and [self::ChainedCompression] for the actual implementations.
/// See algorithms implemented by using the trait [self::CompressionAlgorithmImpl].
trait CompressionMethod {
    fn decompress(&self, compressed: &CompressedMessage) -> Result<Vec<u8>, CompressionError>;

    fn compress(
        &self,
        data: &[u8],
        algorithms: &[CompressionAlgorithm],
    ) -> Result<CompressedMessage, CompressionError>;

    fn get_compression_algorithm(
        &self,
        algo: CompressionAlgorithm,
    ) -> Result<Box<dyn CompressionAlgorithmImpl>, CompressionError> {
        Ok(match algo {
            CompressionAlgorithm::None => Box::new(NoneCompression),
            #[cfg(feature = "compress_pattern_v1")]
            CompressionAlgorithm::PatternV1 => Box::new(PatternV1Compression),
            #[cfg(feature = "compress_lz4")]
            CompressionAlgorithm::LZ4 => Box::new(Lz4Compression),
            _ => Err(CompressionError::UnsupportedAlgorithm(algo))?,
        })
    }
}

struct UnchainedCompression;

impl UnchainedCompression {
    pub const ALGORITHM_PRIORITY: [CompressionAlgorithm; 1] = [CompressionAlgorithm::LZ4];
}

impl CompressionMethod for UnchainedCompression {
    fn decompress(&self, compressed: &CompressedMessage) -> Result<Vec<u8>, CompressionError> {
        let compressed = match compressed {
            CompressedMessage::Unchained(c) => c,
            _ => unreachable!("Decompressor::decompress only passes unchained messages here"),
        };
        let mut data = BoundedOutput::for_message(compressed.original_size as usize)?;
        self.get_compression_algorithm(compressed.compression_algorithm)?
            .decompress(&compressed.data, Some(compressed.original_size), &mut data)?;
        Ok(data.into_vec())
    }

    fn compress(
        &self,
        data: &[u8],
        allowed_algorithms: &[CompressionAlgorithm],
    ) -> Result<CompressedMessage, CompressionError> {
        // Check what algos are supported.
        for algo in Self::ALGORITHM_PRIORITY.iter() {
            if !allowed_algorithms.contains(algo) {
                continue;
            }

            let algo_impl = self.get_compression_algorithm(*algo)?;
            let compressed = algo_impl.compress(data)?;
            return Ok(CompressedMessage::Unchained(CompressedUnchainedMessage {
                compression_algorithm: *algo,
                data: compressed,
                original_size: data.len() as u32,
            }));
        }

        Err(CompressionError::NoSupportedCompressionAlgorithm)
    }
}

struct ChainedCompression;

impl CompressionMethod for ChainedCompression {
    fn decompress(&self, compressed: &CompressedMessage) -> Result<Vec<u8>, CompressionError> {
        let compressed = match compressed {
            CompressedMessage::Chained(c) => c,
            _ => unreachable!("Decompressor::decompress only passes chained messages here"),
        };

        if compressed.original_size < Header::STRUCT_SIZE as u32 {
            Err(CompressionError::InvalidCompressedMessage)?;
        }

        // The buffer's limit is the message's original size, so no item can take the
        // output past it.
        let mut data = BoundedOutput::for_message(compressed.original_size as usize)?;

        for item in compressed.items.iter() {
            let len_before = data.len();
            self.get_compression_algorithm(item.compression_algorithm)?
                .decompress(&item.payload_data, item.original_size, &mut data)?;
            let len_after = data.len();
            if let Some(original_size) = item.original_size
                && len_after - len_before != original_size as usize
            {
                Err(CompressionError::ChainedCompressionFailed(
                    "Decompressed size does not match the item expected size".to_string(),
                ))?;
            }
        }

        if data.len() != compressed.original_size as usize {
            Err(CompressionError::ChainedCompressionFailed(
                "Decompressed size does not match the expected size".to_string(),
            ))?;
        }

        Ok(data.into_vec())
    }

    fn compress(
        &self,
        _data: &[u8],
        _algorithms: &[CompressionAlgorithm],
    ) -> Result<CompressedMessage, CompressionError> {
        // Chained compression is not implemented for sending yet.
        Err(CompressionError::UnsupportedCompressionMethod)
    }
}

/// This trait describes a compression algorithm -- an algorithm that takes a chunk of memory and compresses or decompresses it.
trait CompressionAlgorithmImpl {
    /// Decompress the compressed data into the output buffer.
    ///
    /// `original_size` is the expected decompressed size, when the message
    /// carries one: always for unchained messages (MS-SMB2 2.2.42.1), and
    /// for chained payloads of algorithms that require it (MS-SMB2 2.2.42.2.1).
    ///
    /// `out` is bounded by the message's decompressed size, and checks it before
    /// each append allocates (MS-SMB2 "Decompressing the Chained Message").
    fn decompress(
        &self,
        compressed: &[u8],
        original_size: Option<u32>,
        out: &mut BoundedOutput,
    ) -> Result<(), CompressionError>;

    /// Compress the data into a new buffer.
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, CompressionError>;
}

pub const SUPPORTED_ALGORITHMS: &[CompressionAlgorithm] = &[
    CompressionAlgorithm::None,
    #[cfg(feature = "compress_pattern_v1")]
    CompressionAlgorithm::PatternV1,
    #[cfg(feature = "compress_lz4")]
    CompressionAlgorithm::LZ4,
];

struct NoneCompression;

impl CompressionAlgorithmImpl for NoneCompression {
    fn decompress(
        &self,
        compressed: &[u8],
        original_size: Option<u32>,
        out: &mut BoundedOutput,
    ) -> Result<(), CompressionError> {
        if let Some(original_size) = original_size
            && compressed.len() != original_size as usize
        {
            return Err(CompressionError::InvalidCompressedMessage);
        }

        out.extend_from_slice(compressed)
    }

    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, CompressionError> {
        Ok(data.to_owned())
    }
}

#[cfg(feature = "compress_pattern_v1")]
struct PatternV1Compression;

#[cfg(feature = "compress_pattern_v1")]
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
#[brw(little)]
pub struct PatternV1Payload {
    pattern: u8,
    #[bw(calc = 0)]
    #[br(temp)]
    _reserved1: u8,
    #[bw(calc = 0)]
    #[br(temp)]
    _reserved2: u16,
    repetitions: u32,
}

#[cfg(feature = "compress_pattern_v1")]
impl PatternV1Payload {
    /// Pattern (1), Reserved1 (1), Reserved2 (2) and Repetitions (4):
    /// MS-SMB2 2.2.42.2.2.
    const STRUCT_SIZE: usize = 8;
}

#[cfg(feature = "compress_pattern_v1")]
impl CompressionAlgorithmImpl for PatternV1Compression {
    fn decompress(
        &self,
        compressed: &[u8],
        original_size: Option<u32>,
        out: &mut BoundedOutput,
    ) -> Result<(), CompressionError> {
        if compressed.len() != PatternV1Payload::STRUCT_SIZE {
            return Err(CompressionError::PatternV1InvalidPayloadSize(
                compressed.len(),
            ));
        }
        let mut cursor = Cursor::new(&compressed);

        let parsed_payload = match PatternV1Payload::read(&mut cursor) {
            Ok(p) => p,
            Err(e) => return Err(CompressionError::PatternV1InvalidPayload(e)),
        };
        // An unchained message may use Pattern_V1 too (MS-SMB2 2.2.42.1
        // allows any negotiated algorithm except NONE); its original size
        // must then match the repetitions.
        if let Some(original_size) = original_size
            && parsed_payload.repetitions != original_size
        {
            return Err(CompressionError::PatternV1InvalidDecompressedSize);
        }
        out.extend_repeat(parsed_payload.pattern, parsed_payload.repetitions as usize)
    }

    fn compress(&self, _data: &[u8]) -> Result<Vec<u8>, CompressionError> {
        // Pattern_V1 compression is not implemented for sending yet.
        Err(CompressionError::UnsupportedAlgorithm(
            CompressionAlgorithm::PatternV1,
        ))
    }
}

#[cfg(feature = "compress_lz4")]
struct Lz4Compression;

#[cfg(feature = "compress_lz4")]
impl CompressionAlgorithmImpl for Lz4Compression {
    fn decompress(
        &self,
        compressed: &[u8],
        original_size: Option<u32>,
        out: &mut BoundedOutput,
    ) -> Result<(), CompressionError> {
        // LZ4 always carries an original size (MS-SMB2 2.2.42.2.1).
        let Some(original_size) = original_size else {
            return Err(CompressionError::InvalidCompressedMessage);
        };
        let size =
            lz4_flex::decompress_into(compressed, out.extend_zeroed(original_size as usize)?)?;

        if size != original_size as usize {
            Err(CompressionError::PatternV1InvalidDecompressedSize)?;
        }
        Ok(())
    }

    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, CompressionError> {
        Ok(lz4_flex::compress(data))
    }
}

#[derive(Error, Debug)]
pub enum CompressionError {
    // --- General
    #[error("Unsupported compression algorithm {0}")]
    UnsupportedAlgorithm(CompressionAlgorithm),
    #[error("Decompressed message is invalid")]
    InvalidDecompressedMessage,
    #[error("Invalid compressed message")]
    InvalidCompressedMessage,
    #[error("Chained compression error: {0}")]
    ChainedCompressionFailed(String),
    #[error("Unsupported compression method for message.")]
    UnsupportedCompressionMethod,
    #[error("There is no supported compression algorithm available.")]
    NoSupportedCompressionAlgorithm,
    #[error("Decompressed size {size} exceeds the limit of {limit} bytes")]
    DecompressedSizeExceedsLimit { size: usize, limit: usize },

    // --- LZ4
    #[cfg(feature = "compress_lz4")]
    #[error("LZ4 compression error: {0}")]
    Lz4CompressError(#[from] lz4_flex::block::CompressError),
    #[cfg(feature = "compress_lz4")]
    #[error("LZ4 decompression error: {0}")]
    Lz4DecompressError(#[from] lz4_flex::block::DecompressError),

    // --- PatternV1
    #[cfg(feature = "compress_pattern_v1")]
    #[error("PatternV1 invalid compressed payload")]
    PatternV1InvalidPayload(binrw::Error),
    #[cfg(feature = "compress_pattern_v1")]
    #[error("PatternV1 payload is {0} bytes, expected 8")]
    PatternV1InvalidPayloadSize(usize),
    #[cfg(feature = "compress_pattern_v1")]
    #[error("PatternV1 invalid decompressed size")]
    PatternV1InvalidDecompressedSize,
}

#[cfg(test)]
pub(crate) mod tests {

    use super::*;

    #[test]
    pub fn test_none_algorithm_decompression() {
        let compressed = vec![1, 2, 3, 4, 5];
        let mut out = BoundedOutput::new(compressed.len());
        super::NoneCompression
            .decompress(&compressed, None, &mut out)
            .unwrap();
        assert_eq!(compressed, out.into_vec());
    }

    #[cfg(feature = "compress_pattern_v1")]
    #[test]
    pub fn test_pattern_v1_algorithm_decompression() {
        let pattern_v1_payload_buffer = vec!['h' as u8, 0x0, 0x0, 0x0, 0xee, 0x1, 0x0, 0x0];
        let mut out = BoundedOutput::new(0x1ee);
        super::PatternV1Compression
            .decompress(&pattern_v1_payload_buffer, None, &mut out)
            .unwrap();
    }

    /// A captured chained compressed read response
    /// (a plain header and read response, then a PatternV1 payload).
    pub(crate) fn captured_chained_read_response() -> CompressedMessage {
        CompressedMessage::Chained(CompressedChainedMessage {
            original_size: 1104,
            items: vec![
                CompressedChainedItem {
                    compression_algorithm: CompressionAlgorithm::None,
                    flags: 1,
                    original_size: None,
                    payload_data: vec![
                        0xfe, 0x53, 0x4d, 0x42, 0x40, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x8, 0x0,
                        0x1, 0x0, 0x19, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x7, 0x0, 0x0, 0x0, 0x0,
                        0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x51, 0x0, 0x0, 0x0,
                        0x0, 0x34, 0x0, 0x0, 0xa, 0x9b, 0xe1, 0x41, 0x4b, 0x98, 0x8c, 0xf0, 0xd4,
                        0xcd, 0x0, 0xa3, 0xfa, 0x8a, 0x7c, 0x64, 0x11, 0x0, 0x50, 0x0, 0x0, 0x4,
                        0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    ],
                },
                CompressedChainedItem {
                    compression_algorithm: CompressionAlgorithm::PatternV1,
                    flags: 0,
                    original_size: None,
                    payload_data: vec![0x64, 0x0, 0x0, 0x0, 0x0, 0x4, 0x0, 0x0],
                },
            ],
        })
    }

    #[cfg(feature = "compress_pattern_v1")]
    #[test]
    pub fn test_chained_decompression() {
        let parsed_message = captured_chained_read_response();

        let decompressor = Decompressor::new(&CompressionCapabilities {
            flags: CompressionCapsFlags::new().with_chained(true),
            compression_algorithms: vec![
                CompressionAlgorithm::None,
                CompressionAlgorithm::PatternV1,
            ],
        });
        let (dmsg, draw) = decompressor.decompress(&parsed_message).unwrap();
        assert_eq!(
            draw[..80],
            vec![
                254, 83, 77, 66, 64, 0, 1, 0, 0, 0, 0, 0, 8, 0, 1, 0, 25, 0, 0, 0, 0, 0, 0, 0, 7,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 81, 0, 0, 0, 0, 52, 0, 0, 10, 155,
                225, 65, 75, 152, 140, 240, 212, 205, 0, 163, 250, 138, 124, 100, 17, 0, 80, 0, 0,
                4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        assert_eq!(draw[80..], vec![0x64; 0x400]);
        // This is a compressed read response.
        let plain_unwrapped = dmsg;
        // Validate header
        assert_eq!(
            plain_unwrapped.header,
            Header {
                credit_charge: 1,
                status: Status::Success as u32,
                command: Command::Read,
                credit_request: 1,
                flags: HeaderFlags::new()
                    .with_server_to_redir(true)
                    .with_signed(true)
                    .with_priority_mask(1),
                next_command: 0,
                message_id: 7,
                tree_id: Some(1),
                async_id: None,
                session_id: 0x340000000051,
                signature: 133569463218962867026972765300193336074
            }
        );
        // unwrap & validate read response.
        let read_response = plain_unwrapped.content.to_read().unwrap();
        assert_eq!(
            read_response,
            ReadResponse {
                buffer: vec![0x64; 0x400]
            }
        )
    }

    /// The Pattern_V1 payload from the captured chained read response above.
    #[cfg(feature = "compress_pattern_v1")]
    const CAPTURED_PATTERN_V1_PAYLOAD: [u8; 8] = [0x64, 0x0, 0x0, 0x0, 0x0, 0x4, 0x0, 0x0];

    #[cfg(feature = "compress_pattern_v1")]
    #[test]
    pub fn test_pattern_v1_rejects_payload_size() {
        let short = &CAPTURED_PATTERN_V1_PAYLOAD[..7];
        let long = [&CAPTURED_PATTERN_V1_PAYLOAD[..], &[0]].concat();
        for payload in [short, &long[..]] {
            let result = PatternV1Compression.decompress(
                payload,
                None,
                &mut BoundedOutput::new(MAX_DECOMPRESSED_SIZE),
            );
            assert!(
                matches!(result, Err(CompressionError::PatternV1InvalidPayloadSize(n)) if n == payload.len()),
                "{result:?}"
            );
        }
    }

    /// Asserts that decompression failed on the size bound, with these values.
    #[cfg(any(feature = "compress_lz4", feature = "compress_pattern_v1"))]
    fn assert_size_exceeds<T: std::fmt::Debug>(
        result: Result<T, CompressionError>,
        expected_size: usize,
        expected_limit: usize,
    ) {
        match result {
            Err(CompressionError::DecompressedSizeExceedsLimit { size, limit }) => {
                assert_eq!((size, limit), (expected_size, expected_limit))
            }
            other => panic!("Expected DecompressedSizeExceedsLimit, got {other:?}"),
        }
    }

    /// The chained part of [`captured_chained_read_response`], to patch one field.
    #[cfg(feature = "compress_pattern_v1")]
    fn captured_chained_message() -> CompressedChainedMessage {
        match captured_chained_read_response() {
            CompressedMessage::Chained(message) => message,
            CompressedMessage::Unchained(_) => unreachable!("the captured response is chained"),
        }
    }

    #[cfg(feature = "compress_pattern_v1")]
    #[test]
    pub fn test_unchained_pattern_v1_decompression() {
        let message = |original_size| {
            CompressedMessage::Unchained(CompressedUnchainedMessage {
                original_size,
                compression_algorithm: CompressionAlgorithm::PatternV1,
                data: CAPTURED_PATTERN_V1_PAYLOAD.to_vec(),
            })
        };
        let data = UnchainedCompression.decompress(&message(0x400)).unwrap();
        assert_eq!(data, vec![0x64; 0x400]);

        let result = UnchainedCompression.decompress(&message(0x401));
        assert!(
            matches!(
                result,
                Err(CompressionError::PatternV1InvalidDecompressedSize)
            ),
            "{result:?}"
        );
    }

    #[cfg(feature = "compress_lz4")]
    #[test]
    pub fn test_lz4_requires_original_size() {
        let compressed = lz4_flex::compress(&[0x64; 0x400]);
        let result = Lz4Compression.decompress(
            &compressed,
            None,
            &mut BoundedOutput::new(MAX_DECOMPRESSED_SIZE),
        );
        assert!(
            matches!(result, Err(CompressionError::InvalidCompressedMessage)),
            "{result:?}"
        );
    }

    #[cfg(feature = "compress_pattern_v1")]
    fn chained_decompressor() -> Decompressor {
        Decompressor::new(&CompressionCapabilities {
            flags: CompressionCapsFlags::new().with_chained(true),
            compression_algorithms: vec![
                CompressionAlgorithm::None,
                CompressionAlgorithm::PatternV1,
            ],
        })
    }

    /// An unchained message whose original size is u32::MAX is rejected before
    /// the output buffer is allocated.
    #[cfg(feature = "compress_lz4")]
    #[test]
    pub fn test_unchained_original_size_exceeds_limit() {
        let message = CompressedMessage::Unchained(CompressedUnchainedMessage {
            original_size: u32::MAX,
            compression_algorithm: CompressionAlgorithm::LZ4,
            data: vec![0x10, 0x64],
        });
        let decompressor = Decompressor::new(&CompressionCapabilities {
            flags: CompressionCapsFlags::new(),
            compression_algorithms: vec![CompressionAlgorithm::LZ4],
        });
        assert_size_exceeds(
            decompressor.decompress(&message),
            u32::MAX as usize,
            MAX_DECOMPRESSED_SIZE,
        );
    }

    /// A chained message whose original size is u32::MAX is rejected before
    /// the output buffer is allocated.
    #[cfg(feature = "compress_pattern_v1")]
    #[test]
    pub fn test_chained_original_size_exceeds_limit() {
        let mut message = captured_chained_message();
        message.original_size = u32::MAX;
        assert_size_exceeds(
            chained_decompressor().decompress(&CompressedMessage::Chained(message)),
            u32::MAX as usize,
            MAX_DECOMPRESSED_SIZE,
        );
    }

    /// A Pattern_V1 item with u32::MAX repetitions is rejected before it is expanded.
    #[cfg(feature = "compress_pattern_v1")]
    #[test]
    pub fn test_pattern_v1_repetitions_exceed_original_size() {
        let mut message = captured_chained_message();
        message.items[1].payload_data[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_size_exceeds(
            chained_decompressor().decompress(&CompressedMessage::Chained(message)),
            80 + u32::MAX as usize,
            1104,
        );
    }

    /// Chained items whose sizes add up to more than the declared original size
    /// are rejected before the item that crosses it is decompressed.
    #[cfg(feature = "compress_pattern_v1")]
    #[test]
    pub fn test_chained_items_exceed_original_size() {
        let mut message = captured_chained_message();
        message.original_size -= 1;
        assert_size_exceeds(
            chained_decompressor().decompress(&CompressedMessage::Chained(message)),
            1104,
            1103,
        );
    }
}
