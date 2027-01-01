//! The parts of the agent protocol this program reads and writes by hand.
//!
//! A message another agent is to answer is passed on as it came. Decoding it
//! would only spread what is in it, a private key for one, over more memory.
//! What is needed from such a message is its type and, of some, a field or
//! two.

/// Upper bound for one protocol message, the same as in OpenSSH.
pub const MAX_MESSAGE_LEN: usize = 256 * 1024;

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const REMOVE_ALL_IDENTITIES: u8 = 19;
pub const EXTENSION: u8 = 27;
pub const EXTENSION_RESPONSE: u8 = 29;

/// Takes a `string` off the front of `input`.
pub fn take_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = take_u32(input)?;
    let (value, rest) = input.split_at_checked(len as usize)?;
    *input = rest;
    Some(value)
}

/// Takes a `uint32` off the front of `input`.
pub fn take_u32(input: &mut &[u8]) -> Option<u32> {
    let (value, rest) = input.split_first_chunk::<4>()?;
    *input = rest;
    Some(u32::from_be_bytes(*value))
}

/// Appends a `string`.
pub fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

/// The name and the rest of an extension request, first byte included in
/// `message`. `None`: the message is no extension request.
pub fn extension(message: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&EXTENSION, mut body) = message.split_first()? else {
        return None;
    };
    let name = take_string(&mut body)?;
    Some((name, body))
}

/// A key an agent offers: the public key as it goes over the wire and the
/// comment the agent has for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub blob: Vec<u8>,
    pub comment: String,
}

/// The keys in an answer to `REQUEST_IDENTITIES`, or `None` if the message
/// is not such an answer.
pub fn identities(answer: &[u8]) -> Option<Vec<Identity>> {
    let (&IDENTITIES_ANSWER, mut rest) = answer.split_first()? else {
        return None;
    };
    let count = take_u32(&mut rest)?;
    let mut found = Vec::new();
    for _ in 0..count {
        let blob = take_string(&mut rest)?.to_vec();
        let comment = String::from_utf8_lossy(take_string(&mut rest)?).into_owned();
        found.push(Identity { blob, comment });
    }
    Some(found)
}

/// An answer to `REQUEST_IDENTITIES` that lists `keys`.
pub fn identities_answer(keys: &[Identity]) -> Vec<u8> {
    let mut answer = vec![IDENTITIES_ANSWER];
    answer.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for key in keys {
        put_string(&mut answer, &key.blob);
        put_string(&mut answer, key.comment.as_bytes());
    }
    answer
}

/// The key and the data of a `SIGN_REQUEST`, without its type byte.
pub fn sign_request(mut body: &[u8]) -> Option<(&[u8], &[u8])> {
    let blob = take_string(&mut body)?;
    let data = take_string(&mut body)?;
    Some((blob, data))
}

/// The flags of a `SIGN_REQUEST`, without its type byte: what follows the
/// key and the data.
pub fn sign_flags(mut body: &[u8]) -> Option<u32> {
    take_string(&mut body)?;
    take_string(&mut body)?;
    take_u32(&mut body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(blob: &[u8], comment: &str) -> Identity {
        Identity {
            blob: blob.to_vec(),
            comment: comment.to_owned(),
        }
    }

    #[test]
    fn string_is_a_length_and_that_many_bytes() {
        let mut input: &[u8] = &[0, 0, 0, 2, b'h', b'i', 0, 0, 0, 0, 7];
        assert_eq!(take_string(&mut input), Some(&b"hi"[..]));
        assert_eq!(take_string(&mut input), Some(&b""[..]));
        assert_eq!(input, [7]);
    }

    #[test]
    fn string_longer_than_what_is_there_is_not_taken() {
        let mut input: &[u8] = &[0, 0, 0, 3, b'h', b'i'];
        assert_eq!(take_string(&mut input), None);
        let mut input: &[u8] = &[0xff, 0xff, 0xff, 0xff];
        assert_eq!(take_string(&mut input), None);
        let mut input: &[u8] = &[0, 0];
        assert_eq!(take_string(&mut input), None);
    }

    #[test]
    fn list_of_keys_survives_the_round_trip() {
        let keys = vec![key(b"first key", "one"), key(b"second", "")];
        let answer = identities_answer(&keys);
        assert_eq!(
            answer[..5],
            [IDENTITIES_ANSWER, 0, 0, 0, 2],
            "the type and the number of keys"
        );
        assert_eq!(identities(&answer), Some(keys));
        assert_eq!(identities(&identities_answer(&[])), Some(Vec::new()));
    }

    #[test]
    fn answer_that_is_not_a_list_of_keys_has_none() {
        assert_eq!(identities(&[FAILURE]), None);
        assert_eq!(identities(&[]), None);
        // Says two keys, has one.
        let mut answer = identities_answer(&[key(b"only", "one")]);
        answer[4] = 2;
        assert_eq!(identities(&answer), None);
    }

    #[test]
    fn sign_request_has_the_key_then_the_data() {
        let mut body = Vec::new();
        put_string(&mut body, b"key blob");
        put_string(&mut body, b"data to sign");
        body.extend_from_slice(&[0, 0, 0, 4]);
        assert_eq!(
            sign_request(&body),
            Some((&b"key blob"[..], &b"data to sign"[..]))
        );
        assert_eq!(sign_request(&body[..10]), None);
    }
}
