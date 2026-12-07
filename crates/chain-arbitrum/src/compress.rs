//! Brotli as Nitro uses it (`arbcompress`): a transaction's L1 data units come from the length of
//! its fast compression (`CompressFast`: window 22, generic mode) at quality 0, and from ArbOS 20
//! at ArbOS's brotli compression level (1 on Arbitrum One). The lengths have to be C brotli's: the
//! workspace patches the `brotli` crate with `vendor/brotli`, whose quality-1 encoder is fixed to
//! match C's (vendor/UPSTREAMS.toml).

/// The length of `input` compressed at brotli quality `level`, window 22, as C brotli's one-shot
/// `BrotliEncoderCompress` makes it (what `CompressFast` calls, with `compressedBufferSizeFor`'s
/// buffer): the whole input handed to the encoder at once, with its size as the hint, then the
/// uncompressed stream should that come out larger than brotli's bound. Fed piecewise (brotli's
/// `BrotliCompress` reads 4 KiB at a time), quality 0 compresses each piece as its own block,
/// longer for inputs past a piece.
pub fn brotli_fast_len(input: &[u8], level: u32) -> u64 {
    use brotli::enc::encode::{
        BrotliEncoderDestroyInstance, BrotliEncoderOperation, BrotliEncoderParameter, BrotliEncoderStateStruct,
    };
    use brotli::enc::{BrotliEncoderMaxCompressedSize, StandardAlloc};

    if input.is_empty() {
        return 1;
    }
    let max = BrotliEncoderMaxCompressedSize(input.len());
    let buffer = input.len() + (input.len() >> 10) * 8 + 64;
    let mut out = vec![0u8; buffer];
    let mut state = BrotliEncoderStateStruct::new(StandardAlloc::default());
    state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_QUALITY, level);
    state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_LGWIN, 22);
    // BROTLI_MODE_GENERIC.
    state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_MODE, 0);
    state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_SIZE_HINT, input.len() as u32);
    let (mut available_in, mut in_offset) = (input.len(), 0);
    let (mut available_out, mut out_offset, mut total) = (buffer, 0, Some(0));
    let done = state.compress_stream(
        BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
        &mut available_in,
        input,
        &mut in_offset,
        &mut available_out,
        &mut out,
        &mut out_offset,
        &mut total,
        &mut |_, _, _, _| (),
    ) && state.is_finished();
    BrotliEncoderDestroyInstance(&mut state);
    let len = total.unwrap_or_default();
    if done && len <= max {
        return len as u64;
    }
    uncompressed_stream_len(input.len()) as u64
}

/// `MakeUncompressedStream`'s length: a header, each chunk of up to 2^24 bytes stored behind a
/// three- or four-byte meta-block header, and a closing byte.
fn uncompressed_stream_len(mut size: usize) -> usize {
    let mut len = 2;
    while size > 0 {
        let chunk = size.min(1 << 24);
        len += if chunk > 1 << 20 { 4 } else { 3 } + chunk;
        size -= chunk;
    }
    len + 1
}

/// `arbcompress.Decompress`: a whole brotli stream decompressed as the reference C decoder does it
/// in one call: all the input at once into an output of `max` bytes, succeeding only if the stream
/// finishes within them; large-window streams refused (brotli-decompressor's other constructors
/// accept them); input after the stream's end ignored.
pub fn brotli_decompress(input: &[u8], max: usize) -> Result<Vec<u8>, String> {
    use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, HeapAlloc, HuffmanCode};
    let mut state = BrotliState::new_strict(
        HeapAlloc::<u8>::new(0),
        HeapAlloc::<u32>::new(0),
        HeapAlloc::<HuffmanCode>::new(HuffmanCode::default()),
    );
    let mut out = vec![0u8; max];
    let (mut available_in, mut input_offset) = (input.len(), 0);
    let (mut available_out, mut output_offset, mut total_out) = (max, 0, 0);
    let result = BrotliDecompressStream(
        &mut available_in,
        &mut input_offset,
        input,
        &mut available_out,
        &mut output_offset,
        &mut out,
        &mut total_out,
        &mut state,
    );
    match result {
        BrotliResult::ResultSuccess => {
            out.truncate(output_offset);
            Ok(out)
        }
        BrotliResult::NeedsMoreOutput => Err(format!("result too large: more than {max} bytes")),
        BrotliResult::NeedsMoreInput => Err("failed decompression: the stream is cut short".to_owned()),
        BrotliResult::ResultFailure => Err("failed decompression".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one-shot stream: valid brotli, and past brotli's 4 KiB reads it finds the matches that
    /// cross a read (a piecewise encoder at quality 0 can't).
    #[test]
    fn large_inputs_compress_as_one_block() {
        let mut data = Vec::new();
        for i in 0..5_000u32 {
            data.extend((i.wrapping_mul(2_654_435_761) >> 24).to_le_bytes()[..1].iter());
        }
        // The second half repeats the first: across the 4 KiB boundary.
        data.extend_from_within(..2_500);
        let one_shot = brotli_fast_len(&data, 0);
        let params = brotli::enc::BrotliEncoderParams { quality: 0, lgwin: 22, ..Default::default() };
        let mut piecewise = Vec::new();
        brotli::BrotliCompress(&mut data.as_slice(), &mut piecewise, &params).unwrap();
        assert!(one_shot < piecewise.len() as u64, "{one_shot} vs {}", piecewise.len());
        let mut compressed = vec![0u8; data.len() * 2 + 64];
        let mut size = compressed.len();
        {
            use brotli::enc::encode::*;
            let mut state = BrotliEncoderStateStruct::new(brotli::enc::StandardAlloc::default());
            state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_QUALITY, 0);
            state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_LGWIN, 22);
            state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_SIZE_HINT, data.len() as u32);
            let (mut available_in, mut in_offset, mut out_offset, mut total) = (data.len(), 0, 0, Some(0));
            assert!(state.compress_stream(
                BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
                &mut available_in,
                &data,
                &mut in_offset,
                &mut size,
                &mut compressed,
                &mut out_offset,
                &mut total,
                &mut |_, _, _, _| (),
            ));
            compressed.truncate(total.unwrap());
        }
        assert_eq!(compressed.len() as u64, one_shot);
        assert_eq!(brotli_decompress(&compressed, data.len()).unwrap(), data);
        assert_eq!(uncompressed_stream_len(10), 16);
    }

    /// Calldata-like bytes (a selector, then words: zero-padded addresses and amounts, zeros and
    /// noise) from a fixed xorshift sequence.
    fn calldata(length: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut data = Vec::with_capacity(length + 32);
        let noise = |data: &mut Vec<u8>, n: u64, next: &mut dyn FnMut() -> u64| {
            for _ in 0..n {
                data.push((next() >> 56) as u8);
            }
        };
        noise(&mut data, 4, &mut next);
        while data.len() < length {
            let r = next() % 100;
            if r < 40 {
                data.extend([0; 12]);
                noise(&mut data, 20, &mut next);
            } else if r < 70 {
                let m = 1 + next() % 11;
                data.extend(std::iter::repeat_n(0, 32 - m as usize));
                noise(&mut data, m, &mut next);
            } else if r < 85 {
                data.extend([0; 32]);
            } else {
                noise(&mut data, 32, &mut next);
            }
        }
        data.truncate(length);
        data
    }

    /// C brotli's one-shot `BrotliEncoderCompress` (window 22, generic mode; 1.0.10, 1.1.1 and
    /// 1.2.1 agree) on the same bytes. 24,000 and 30,000 bytes take the 2^15-entry hash table,
    /// where quality 1 differed before the vendored crate's fix (12,569 and 15,973).
    #[test]
    fn sizes_are_c_brotlis() {
        for (length, quality_0, quality_1) in
            [(12_000, 7_103, 6_225), (24_000, 14_254, 12_457), (30_000, 18_144, 15_854), (60_000, 34_677, 31_335)]
        {
            let data = calldata(length);
            assert_eq!(brotli_fast_len(&data, 0), quality_0, "quality 0, {length} bytes");
            assert_eq!(brotli_fast_len(&data, 1), quality_1, "quality 1, {length} bytes");
        }
    }

    #[test]
    fn decompression_round_trips_within_its_limit() {
        let data = b"arbitrum nitro arbitrum nitro arbitrum nitro".repeat(10);
        let params = brotli::enc::BrotliEncoderParams { quality: 0, lgwin: 22, ..Default::default() };
        let mut compressed = Vec::new();
        brotli::BrotliCompress(&mut data.as_slice(), &mut compressed, &params).unwrap();
        assert_eq!(brotli_fast_len(&data, 0), compressed.len() as u64);
        assert_eq!(brotli_decompress(&compressed, data.len()).unwrap(), data);
        assert!(brotli_decompress(&compressed, data.len() - 1).is_err());
        assert!(brotli_decompress(b"not brotli", 100).is_err());
    }

    /// A stream of one static-dictionary word, decoded without a custom dictionary, and the same
    /// stream with bytes after its end, which are ignored.
    #[test]
    fn decompression_is_the_reference_decoders() {
        let v1 = alloy_primitives::hex!("1b030000208242800000");
        let word = brotli_decompress(&v1, 4).unwrap();
        assert_eq!(word.len(), 4);
        let mut v7 = v1.to_vec();
        v7.extend_from_slice(&[0x01, 0x02, 0x03, 0xff]);
        assert_eq!(brotli_decompress(&v7, 4).unwrap(), word);
        // Exactly the limit is fine; one byte less is too large.
        assert!(brotli_decompress(&v1, 3).is_err());
        // Cut short: fails.
        assert!(brotli_decompress(&v1[..5], 4).is_err());
    }

    /// The reference decoder refuses large-window streams; brotli-decompressor's default state
    /// would decode them.
    #[test]
    fn large_window_streams_fail() {
        let input: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let compress = |large_window: bool| {
            let params = brotli::enc::BrotliEncoderParams { large_window, lgwin: if large_window { 25 } else { 22 }, ..Default::default() };
            let mut out = Vec::new();
            brotli::BrotliCompress(&mut input.as_slice(), &mut out, &params).unwrap();
            out
        };
        assert_eq!(brotli_decompress(&compress(false), input.len()).unwrap(), input);
        assert!(brotli_decompress(&compress(true), input.len()).is_err());
    }

}
