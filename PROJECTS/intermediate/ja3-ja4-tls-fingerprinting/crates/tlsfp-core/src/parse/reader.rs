// ©AngelaMos | 2026
// reader.rs
//
// Bounds checked cursor over the bytes of a packet
//
// Every read checks how much is left before it moves on, and returns
// ParseError::Truncated if that is too little. So a length that lies is an
// ordinary error and never a read out of bounds. The slices borrow from the
// packet, and nothing is copied. The u8, u16, or u24 in the name of a take or
// sub method is the width of the length that stands in front of the data.
//
// Connects to:
//   hello.rs, record.rs, cert.rs - read the wire format through it
//   error.rs - ParseError

use crate::error::{ParseError, Result};

pub struct Reader<'pkt> {
    buf: &'pkt [u8],
    pos: usize,
}

impl<'pkt> Reader<'pkt> {
    #[must_use]
    pub const fn new(buf: &'pkt [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn need(&self, n: usize) -> Result<()> {
        if self.remaining() < n {
            return Err(ParseError::Truncated {
                needed: n,
                have: self.remaining(),
            });
        }
        Ok(())
    }

    pub fn u8(&mut self) -> Result<u8> {
        self.need(1)?;
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn u16(&mut self) -> Result<u16> {
        self.need(2)?;
        let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    pub fn u24(&mut self) -> Result<u32> {
        self.need(3)?;
        let v = u32::from_be_bytes([
            0,
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
        ]);
        self.pos += 3;
        Ok(v)
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.need(4)?;
        let v = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub fn take(&mut self, n: usize) -> Result<&'pkt [u8]> {
        self.need(n)?;
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    pub fn take_u8_vec(&mut self) -> Result<&'pkt [u8]> {
        let len = self.u8()? as usize;
        self.take(len)
    }

    pub fn take_u16_vec(&mut self) -> Result<&'pkt [u8]> {
        let len = self.u16()? as usize;
        self.take(len)
    }

    pub fn take_u24_vec(&mut self) -> Result<&'pkt [u8]> {
        let len = self.u24()? as usize;
        self.take(len)
    }

    pub fn sub_u16_vec(&mut self) -> Result<Reader<'pkt>> {
        let len = self.u16()? as usize;
        let slice = self.take(len)?;
        Ok(Reader::new(slice))
    }

    pub fn sub_u24_vec(&mut self) -> Result<Reader<'pkt>> {
        let len = self.u24()? as usize;
        let slice = self.take(len)?;
        Ok(Reader::new(slice))
    }
}

#[cfg(test)]
mod tests {
    use super::Reader;
    use crate::error::ParseError;

    #[test]
    fn reads_widths_in_order() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let mut r = Reader::new(&data);
        assert_eq!(r.u8().unwrap(), 0x01);
        assert_eq!(r.u16().unwrap(), 0x0203);
        assert_eq!(r.u24().unwrap(), 0x0004_0506);
        assert!(r.is_empty());
    }

    #[test]
    fn short_read_is_an_error_not_a_panic() {
        let data = [0x01];
        let mut r = Reader::new(&data);
        assert_eq!(
            r.u16().unwrap_err(),
            ParseError::Truncated { needed: 2, have: 1 }
        );
    }

    #[test]
    fn length_prefixed_take_respects_bounds() {
        let data = [0x03, 0xaa, 0xbb, 0xcc, 0xff];
        let mut r = Reader::new(&data);
        assert_eq!(r.take_u8_vec().unwrap(), &[0xaa, 0xbb, 0xcc]);
        assert_eq!(r.u8().unwrap(), 0xff);
    }

    #[test]
    fn sub_vector_isolates_a_region() {
        let data = [0x00, 0x02, 0x11, 0x22, 0x33];
        let mut r = Reader::new(&data);
        let mut sub = r.sub_u16_vec().unwrap();
        assert_eq!(sub.remaining(), 2);
        assert_eq!(sub.u16().unwrap(), 0x1122);
        assert_eq!(r.u8().unwrap(), 0x33);
    }
}
