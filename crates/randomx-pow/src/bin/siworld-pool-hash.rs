use std::{
    env,
    io::{self, BufRead, Read, Write},
    thread,
};

use siworld_randomx_pow::{Cache, Dataset, Digest, Implementation};

const REQUEST_BYTES: u64 = 64 + 1 + 64 + 1 + 16 + 1;
const WORKER_REQUEST_BYTES: u64 = REQUEST_BYTES + 4 + 1 + 64 + 1;
const WORKER_BATCH_LIMIT: u32 = 4096;

fn decode_hex<const N: usize>(input: &[u8]) -> Option<[u8; N]> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    if input.len() != N * 2 {
        return None;
    }
    let mut decoded = [0; N];
    let (pairs, _) = input.as_chunks::<2>();
    for (byte, &[high, low]) in decoded.iter_mut().zip(pairs) {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(decoded)
}

fn parse_request(line: &[u8]) -> Option<(Digest, Digest, u64)> {
    if line.len() as u64 != REQUEST_BYTES {
        return None;
    }
    let mut fields = line.strip_suffix(b"\n")?.split(|&byte| byte == b' ');
    let key = decode_hex(fields.next()?)?;
    let seed = decode_hex(fields.next()?)?;
    let nonce = u64::from_be_bytes(decode_hex(fields.next()?)?);
    fields.next().is_none().then_some((key, seed, nonce))
}

fn write_digest(output: &mut impl Write, digest: Digest) -> io::Result<()> {
    for byte in digest {
        write!(output, "{byte:02x}")?;
    }
    writeln!(output)
}

fn read_line(input: &mut impl BufRead, line: &mut Vec<u8>, limit: u64) -> io::Result<bool> {
    line.clear();
    if (&mut *input).take(limit).read_until(b'\n', line)? == 0 {
        return Ok(false);
    }
    if !line.ends_with(b"\n") {
        input.skip_until(b'\n')?;
    }
    Ok(true)
}

fn verify(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut line = Vec::with_capacity(REQUEST_BYTES as usize);
    let mut cached: Option<(Digest, Cache)> = None;
    while read_line(&mut input, &mut line, REQUEST_BYTES)? {
        let result = parse_request(&line).and_then(|(key, seed, nonce)| {
            if cached.as_ref().is_none_or(|(current, _)| *current != key) {
                cached = None;
                let cache = Cache::new(&key, Implementation::Hardware).ok()?;
                cached = Some((key, cache));
            }
            let mut vm = cached.as_ref()?.1.vm().ok()?;
            Some(vm.hash_header(seed, nonce))
        });
        match result {
            Some(digest) => write_digest(&mut output, digest)?,
            None => writeln!(output, "error")?,
        }
        output.flush()?;
    }
    Ok(())
}

struct Range {
    key: Digest,
    seed: Digest,
    start: u64,
    count: u32,
    target: Digest,
}

impl Range {
    fn parse([key, seed, start, count, target]: [&[u8]; 5]) -> Option<Self> {
        if !count.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let count = std::str::from_utf8(count).ok()?.parse::<u32>().ok()?;
        let start = u64::from_be_bytes(decode_hex(start)?);
        start.checked_add(u64::from(count.saturating_sub(1)))?;
        Some(Self {
            key: decode_hex(key)?,
            seed: decode_hex(seed)?,
            start,
            count,
            target: decode_hex(target)?,
        })
    }
}

fn write_share(output: &mut impl Write, nonce: u64, digest: Digest) -> io::Result<()> {
    write!(output, "{nonce:016x} ")?;
    write_digest(output, digest)?;
    output.flush()
}

fn search(mut output: impl Write, fields: [&str; 5]) -> io::Result<()> {
    let range = Range::parse(fields.map(str::as_bytes))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid search arguments"))?;
    if range.count == 0 {
        return Ok(());
    }
    let cache = Cache::new(&range.key, Implementation::Hardware).map_err(io::Error::other)?;
    let mut vm = cache.vm().map_err(io::Error::other)?;
    for offset in 0..u64::from(range.count) {
        let nonce = range.start + offset;
        let digest = vm.hash_header(range.seed, nonce);
        if digest < range.target {
            write_share(&mut output, nonce, digest)?;
        }
    }
    Ok(())
}

fn search_fast(
    range: &Range,
    dataset: &Dataset,
    threads: usize,
    output: &mut impl Write,
) -> io::Result<()> {
    let count = range.count as usize;
    let threads = threads.min(count);
    thread::scope(|scope| {
        let mut workers = Vec::with_capacity(threads);
        for index in 0..threads {
            workers.push(thread::Builder::new().spawn_scoped(scope, move || {
                let mut vm = dataset.vm().map_err(io::Error::other)?;
                let first = count * index / threads;
                let end = count * (index + 1) / threads;
                let mut shares = Vec::new();
                for offset in first..end {
                    let nonce = range.start + offset as u64;
                    let digest = vm.hash_header(range.seed, nonce);
                    if digest < range.target {
                        shares.push((nonce, digest));
                    }
                }
                Ok::<_, io::Error>(shares)
            })?);
        }
        for worker in workers {
            let shares = worker
                .join()
                .map_err(|_| io::Error::other("RandomX search worker panicked"))??;
            for (nonce, digest) in shares {
                write_share(output, nonce, digest)?;
            }
        }
        Ok(())
    })
}

fn worker(mut input: impl BufRead, mut output: impl Write, threads: usize) -> io::Result<()> {
    let mut line = Vec::with_capacity(WORKER_REQUEST_BYTES as usize);
    let mut cached: Option<(Digest, Dataset)> = None;
    while read_line(&mut input, &mut line, WORKER_REQUEST_BYTES)? {
        let range = line.strip_suffix(b"\n").and_then(|bytes| {
            let fields: Vec<_> = bytes.split(|&byte| byte == b' ').collect();
            Range::parse(fields.as_slice().try_into().ok()?)
        });
        let result = (|| -> io::Result<()> {
            let range = range
                .filter(|job| (1..=WORKER_BATCH_LIMIT).contains(&job.count))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid worker range")
                })?;
            if cached.as_ref().is_none_or(|(key, _)| *key != range.key) {
                cached = None;
                let cache =
                    Cache::new(&range.key, Implementation::Hardware).map_err(io::Error::other)?;
                let dataset = Dataset::new(&cache, threads).map_err(io::Error::other)?;
                cached = Some((range.key, dataset));
            }
            let (_, dataset) = cached.as_ref().expect("cache initialized");
            search_fast(&range, dataset, threads, &mut output)
        })();
        if result.is_ok() {
            writeln!(output, "done")?;
        } else {
            writeln!(output, "error")?;
        }
        output.flush()?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let output = io::BufWriter::new(io::stdout().lock());
    match args.as_slice() {
        [] => verify(io::stdin().lock(), output),
        [mode, key, seed, start, count, target] if mode == "search" => {
            search(output, [key, seed, start, count, target])
        }
        [mode, threads] if mode == "worker" => {
            let threads = threads
                .parse::<usize>()
                .ok()
                .filter(|count| (1..=256).contains(count))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "worker threads must be 1–256")
                })?;
            worker(io::stdin().lock(), output, threads)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: siworld-pool-hash [search KEY SEED START COUNT TARGET | worker THREADS]",
        )),
    }
}
