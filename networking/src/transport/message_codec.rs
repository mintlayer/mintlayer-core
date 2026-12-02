// Copyright (c) 2022 RBB S.r.l
// opensource@mintlayer.org
// SPDX-License-Identifier: MIT
// Licensed under the MIT License;
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://github.com/mintlayer/mintlayer-core/blob/master/LICENSE
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::{marker::PhantomData, mem::size_of};

use bytes::{Buf, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

use crate::{
    Result,
    error::{MessageCodecError, NetworkingError},
};
use serialization::{DecodeAll, Encode};

/// The header that precedes each message and specifies the size of the message, not including
/// the header itself.
type MsgLenHeader = u32;

/// Maximum buffer reservation step before a full frame arrives.
const MAX_DECODE_RESERVE_CHUNK: usize = 64 * 1024;

/// Maximum buffer capacity retained when a receive buffer becomes empty.
const MAX_IDLE_BUFFER_CAPACITY: usize = 64 * 1024;

pub struct MessageCodec<Msg> {
    max_encoded_message_size: Option<usize>,
    _phantom_msg: PhantomData<Msg>,
}

impl<Msg> MessageCodec<Msg> {
    pub fn new(max_encoded_message_size: Option<usize>) -> Self {
        Self {
            max_encoded_message_size,
            _phantom_msg: PhantomData::<Msg>,
        }
    }

    fn check_encoded_message_size(&self, size: usize) -> Result<()> {
        if let Some(max_message_size) = self.max_encoded_message_size
            && size > max_message_size
        {
            return Err(MessageCodecError::MessageTooLarge {
                actual_size: size,
                max_size: max_message_size,
            }
            .into());
        }

        Ok(())
    }
}

impl<Msg: DecodeAll> Decoder for MessageCodec<Msg> {
    type Item = Msg;
    type Error = NetworkingError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>> {
        if src.len() < size_of::<MsgLenHeader>() {
            return Ok(None);
        }

        let (header, remaining_bytes) = src.split_at(size_of::<MsgLenHeader>());

        // Unwrap is safe here because the header size is exactly size_of::<Header>().
        let length = MsgLenHeader::from_le_bytes(header.try_into().expect("valid size")) as usize;

        self.check_encoded_message_size(length)?;

        if remaining_bytes.len() < length {
            let needed = length - remaining_bytes.len();
            src.reserve(needed.min(MAX_DECODE_RESERVE_CHUNK));
            return Ok(None);
        }

        let (body, _) = remaining_bytes.split_at(length);

        let decode_res = Msg::decode_all(&mut &body[..]);

        let frame_len = size_of::<MsgLenHeader>().checked_add(length).ok_or_else(|| {
            MessageCodecError::MessageTooLarge {
                actual_size: length,
                max_size: self.max_encoded_message_size.unwrap_or(usize::MAX),
            }
        })?;
        src.advance(frame_len);

        if src.is_empty() && src.capacity() > MAX_IDLE_BUFFER_CAPACITY {
            *src = BytesMut::new();
        }

        match decode_res {
            Ok(msg) => Ok(Some(msg)),
            Err(e) => Err(MessageCodecError::InvalidEncodedData(e).into()),
        }
    }
}

impl<Msg: Encode> Encoder<Msg> for MessageCodec<Msg> {
    type Error = NetworkingError;

    fn encode(&mut self, msg: Msg, dst: &mut BytesMut) -> Result<()> {
        let encoded = msg.encode();

        self.check_encoded_message_size(encoded.len())?;

        let len_u32 =
            u32::try_from(encoded.len()).map_err(|_| MessageCodecError::MessageTooLarge {
                actual_size: encoded.len(),
                max_size: u32::MAX as usize,
            })?;
        let len_slice = u32::to_le_bytes(len_u32);

        dst.reserve(size_of::<MsgLenHeader>().saturating_add(encoded.len()));
        dst.extend_from_slice(&len_slice);
        dst.extend_from_slice(&encoded);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use randomness::RngExt;
    use serialization::{Decode, Encode};
    use test_utils::random::Seed;

    use crate::error::NetworkingError;

    use super::*;

    #[derive(Encode, Decode, Clone, PartialEq, Eq, Debug)]
    struct TestMessage {
        data: u64,
    }

    #[tracing::instrument(skip(seed))]
    #[rstest::rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    fn size_limit_encode(#[case] seed: Seed) {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let message = TestMessage { data: rng.random() };

        let mut buf = BytesMut::new();
        // Encode to determine the serialized message length.
        MessageCodec::new(Some(rng.random_range(64..128)))
            .encode(message.clone(), &mut buf)
            .unwrap();
        assert!(buf.len() > size_of::<MsgLenHeader>());

        let message_length = buf.len() - size_of::<MsgLenHeader>();
        let max_length = rng.random_range(0..message_length);
        let mut encoder = MessageCodec::new(Some(max_length));
        let result = encoder.encode(message, &mut buf);
        assert_eq!(
            result,
            Err(NetworkingError::MessageCodecError(
                MessageCodecError::MessageTooLarge {
                    actual_size: message_length,
                    max_size: max_length,
                }
            ))
        );
    }

    #[tracing::instrument(skip(seed))]
    #[rstest::rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    fn size_limit_decode(#[case] seed: Seed) {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let message = TestMessage { data: rng.random() };
        let mut encoded = BytesMut::new();
        MessageCodec::new(Some(rng.random_range(126..512)))
            .encode(message, &mut encoded)
            .unwrap();

        let message_length = encoded.len() - size_of::<MsgLenHeader>();
        let max_length = rng.random_range(0..message_length);
        let mut decoder = MessageCodec::<TestMessage>::new(Some(max_length));
        let result = decoder.decode(&mut encoded);
        assert_eq!(
            result,
            Err(NetworkingError::MessageCodecError(
                MessageCodecError::MessageTooLarge {
                    actual_size: message_length,
                    max_size: max_length,
                }
            ))
        );
    }

    #[tracing::instrument(skip(seed))]
    #[rstest::rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    fn roundtrip(#[case] seed: Seed) {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let message = TestMessage { data: rng.random() };

        let mut encoder = MessageCodec::new(Some(rng.random_range(128..2048)));

        let mut buf = BytesMut::new();
        encoder.encode(message.clone(), &mut buf).unwrap();
        let decoded = encoder.decode(&mut buf).unwrap().unwrap();
        assert_eq!(message, decoded);
    }

    #[derive(Encode, Decode, Clone, PartialEq, Eq, Debug)]
    struct BlobMessage {
        data: Vec<u8>,
    }

    #[test]
    fn large_length_header_does_not_preallocate_full_frame() {
        let max_msg_size = 4 * 1024 * 1024;
        let mut decoder = MessageCodec::<BlobMessage>::new(Some(max_msg_size));
        let mut buf = BytesMut::from(&u32::to_le_bytes(max_msg_size as u32)[..]);

        let decoded = decoder.decode(&mut buf).unwrap();
        assert_eq!(decoded, None);
        assert!(
            buf.capacity() <= size_of::<MsgLenHeader>() + MAX_DECODE_RESERVE_CHUNK + 4096,
            "unexpectedly large preallocation: {}",
            buf.capacity()
        );
    }

    #[test]
    fn decode_shrinks_oversized_empty_buffer() {
        let msg = BlobMessage {
            data: vec![0xAB; MAX_IDLE_BUFFER_CAPACITY * 2],
        };
        let mut codec = MessageCodec::new(Some(4 * 1024 * 1024));
        let mut buf = BytesMut::new();
        codec.encode(msg.clone(), &mut buf).unwrap();
        assert!(buf.capacity() > MAX_IDLE_BUFFER_CAPACITY);

        let decoded = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(buf.is_empty());
        assert!(
            buf.capacity() <= MAX_IDLE_BUFFER_CAPACITY,
            "buffer was not reclaimed after drain: {}",
            buf.capacity()
        );
    }
}
