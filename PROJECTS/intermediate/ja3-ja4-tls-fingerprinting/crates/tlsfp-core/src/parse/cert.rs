// ©AngelaMos | 2026
// cert.rs
//
// Splits a TLS Certificate message into its DER certificates
//
// Reads the framing of TLS 1.2 and earlier, one length for the whole list and
// one for each certificate. TLS 1.3 frames the message in another way, but it
// also encrypts it, so a passive sensor never gets to read that form. The
// certificates come back in the order they were sent, the server's own first.
//
// Key exports:
//   certificate_der_list - the certificates as slices of the message
//   CertificateList - what it returns, with room for four without the heap
//
// Connects to:
//   tls.rs - computes a JA4X for each of them
//   reader.rs - Reader

use smallvec::SmallVec;

use crate::error::Result;
use crate::parse::reader::Reader;

pub type CertificateList<'pkt> = SmallVec<[&'pkt [u8]; 4]>;

pub fn certificate_der_list(body: &[u8]) -> Result<CertificateList<'_>> {
    let mut r = Reader::new(body);
    let mut list = r.sub_u24_vec()?;
    let mut certs = CertificateList::new();
    while !list.is_empty() {
        certs.push(list.take_u24_vec()?);
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::certificate_der_list;
    use crate::error::ParseError;

    fn message(certs: &[&[u8]]) -> Vec<u8> {
        let total: usize = certs.iter().map(|c| c.len() + 3).sum();
        let mut v = Vec::new();
        v.extend_from_slice(&u32::try_from(total).unwrap().to_be_bytes()[1..]);
        for cert in certs {
            v.extend_from_slice(&u32::try_from(cert.len()).unwrap().to_be_bytes()[1..]);
            v.extend_from_slice(cert);
        }
        v
    }

    #[test]
    fn splits_a_two_certificate_chain() {
        let body = message(&[&[0x30, 0x01, 0xaa], &[0x30, 0x02, 0xbb, 0xcc]]);
        let certs = certificate_der_list(&body).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0], &[0x30, 0x01, 0xaa]);
        assert_eq!(certs[1], &[0x30, 0x02, 0xbb, 0xcc]);
    }

    #[test]
    fn truncated_entry_is_an_error_not_a_panic() {
        let mut body = message(&[&[0x30, 0x01, 0xaa]]);
        body.truncate(body.len() - 1);
        assert!(matches!(
            certificate_der_list(&body),
            Err(ParseError::Truncated { .. })
        ));
    }

    #[test]
    fn empty_chain_is_empty() {
        let certs = certificate_der_list(&[0, 0, 0]).unwrap();
        assert!(certs.is_empty());
    }
}
