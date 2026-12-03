//! APK Signature Schemes v2 and v3 with phoenix's key. v3 carries the proof of
//! rotation from the key earlier builds used (see `keys/README.md`), so either
//! kind of install updates in place on Android 9+. Android 7 and 8 only read
//! v2, which has no rotation, so there a patched build installs fresh.

use std::{
   borrow::Cow,
   mem,
   num::NonZero,
   panic,
   sync::atomic::{
      AtomicUsize,
      Ordering,
   },
   thread,
};

use rsa::{
   Pkcs1v15Sign,
   PrivateKey,
   pkcs8::{
      DecodePrivateKey,
      EncodePublicKey,
   },
   traits::PublicKeyParts,
};
use sha2::{
   Digest,
   Sha256,
   Sha512,
};

use crate::{
   Error,
   bytes::le32,
   zip::Archive,
};

const KEY: &[u8] = include_bytes!("../keys/phoenix.pk8");
const CERTIFICATE: &[u8] = include_bytes!("../keys/phoenix.der");
/// apksigner's lineage file, a 12-byte header in front of the proof-of-rotation
/// attribute value.
const LINEAGE: &[u8] = include_bytes!("../keys/lineage");

const V2_BLOCK: u32 = 0x7109_871A;
const V3_BLOCK: u32 = 0xF053_68C0;
/// v2's stripping protection, so Android 9+ rejects the APK if the v3 block is
/// removed.
const STRIPPING_PROTECTION: u32 = 0xBEEF_F00D;
const V3_SCHEME: u32 = 3;
const PROOF_OF_ROTATION: u32 = 0x3BA0_6F8C;
const ROTATION_MIN_SDK: u32 = 28;
const MAX_SDK: u32 = 0x7FFF_FFFF;
const CHUNK: usize = 1 << 20;
const MAGIC: &[u8] = b"APK Sig Block 42";

/// apksigner's choice, SHA-512 for RSA keys over 3072 bits.
#[derive(Clone, Copy)]
enum Hash {
   Sha256,
   Sha512,
}

impl Hash {
   const fn algorithm(self) -> u32 {
      match self {
         Self::Sha256 => 0x0103,
         Self::Sha512 => 0x0104,
      }
   }

   fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
      fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
         let mut hasher = D::new();
         for part in parts {
            hasher.update(part);
         }
         hasher.finalize().to_vec()
      }
      match self {
         Self::Sha256 => run::<Sha256>(parts),
         Self::Sha512 => run::<Sha512>(parts),
      }
   }

   /// The digest of one chunk, given as the slices of the parts it spans.
   fn chunk(self, slices: &[&[u8]]) -> Result<Vec<u8>, Error> {
      let size = le32(slices.iter().map(|slice| slice.len()).sum())?;
      let parts = [&[0xA5][..], &size]
         .into_iter()
         .chain(slices.iter().copied());
      Ok(self.digest(&parts.collect::<Vec<_>>()))
   }
}

/// Signs `archive`: the signing block goes in front of the central directory
/// and the end record points past it.
pub fn sign(archive: &mut Archive<'_>) -> Result<(), Error> {
   let key = PrivateKey::from_pkcs8_der(KEY).map_err(|source| Error::Key(source.to_string()))?;
   let public = key
      .to_public_key()
      .to_public_key_der()
      .map_err(|source| Error::Key(source.to_string()))?;
   let hash = if key.size() * 8 > 3072 {
      Hash::Sha512
   } else {
      Hash::Sha256
   };
   let lineage = LINEAGE
      .get(12..)
      .ok_or_else(|| Error::Key("lineage file truncated".into()))?;

   let directory = archive.directory;
   let (entries, rest) = archive.parts.split_at(directory);
   let mut chunks = Vec::new();
   for section in [entries, &rest[..1], &rest[1..]] {
      split_section(section, &mut chunks);
   }
   let digests = digest_chunks(hash, &chunks)?;
   let count = le32(digests.len())?;
   let mut top = vec![&[0x5A][..], &count];
   top.extend(digests.iter().map(Vec::as_slice));
   let digest = hash.digest(&top);

   let algorithm = hash.algorithm().to_le_bytes();
   let digests = prefixed(&prefixed(&[&algorithm[..], &prefixed(&digest)?].concat())?)?;
   let certificates = prefixed(&prefixed(CERTIFICATE)?)?;
   let public = prefixed(public.as_bytes())?;
   let sign_data = |data: &[u8]| -> Result<Vec<u8>, Error> {
      let padding = match hash {
         Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
         Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
      };
      let signature = key
         .sign(padding, &hash.digest(&[data]))
         .map_err(|source| Error::Key(source.to_string()))?;
      prefixed(&prefixed(
         &[&algorithm[..], &prefixed(&signature)?].concat(),
      )?)
   };

   let v2_attributes = prefixed(&prefixed(
      &[STRIPPING_PROTECTION.to_le_bytes(), V3_SCHEME.to_le_bytes()].concat(),
   )?)?;
   let v2_data = [&digests[..], &certificates, &v2_attributes].concat();
   let v2_signers = prefixed(&prefixed(
      &[&prefixed(&v2_data)?[..], &sign_data(&v2_data)?, &public].concat(),
   )?)?;

   let sdk = [ROTATION_MIN_SDK.to_le_bytes(), MAX_SDK.to_le_bytes()].concat();
   let v3_attributes = prefixed(&prefixed(
      &[&PROOF_OF_ROTATION.to_le_bytes()[..], lineage].concat(),
   )?)?;
   let v3_data = [&digests[..], &certificates, &sdk, &v3_attributes].concat();
   let v3_signers = prefixed(&prefixed(
      &[
         &prefixed(&v3_data)?[..],
         &sdk,
         &sign_data(&v3_data)?,
         &public,
      ]
      .concat(),
   )?)?;

   let pair = |id: u32, signers: &[u8]| {
      [
         &((4 + signers.len()) as u64).to_le_bytes()[..],
         &id.to_le_bytes(),
         signers,
      ]
      .concat()
   };
   let pairs = [pair(V2_BLOCK, &v2_signers), pair(V3_BLOCK, &v3_signers)].concat();
   let size = ((pairs.len() + 8 + MAGIC.len()) as u64).to_le_bytes();
   let block = [&size[..], &pairs, &size, MAGIC].concat();

   let start = le32(entries.iter().map(|part| part.len()).sum::<usize>() + block.len())?;
   let end = archive.parts[directory + 1].to_mut();
   end[16..20].copy_from_slice(&start);
   archive.parts.insert(directory, Cow::Owned(block));
   Ok(())
}

/// Splits one section into 1 MiB chunks, each the slices of the parts it
/// spans. A chunk may span parts but never another section.
fn split_section<'p>(parts: &'p [Cow<'_, [u8]>], out: &mut Vec<Vec<&'p [u8]>>) {
   let mut chunk = Vec::new();
   let mut filled = 0;
   for part in parts {
      let mut rest = &part[..];
      while !rest.is_empty() {
         let (head, tail) = rest.split_at(rest.len().min(CHUNK - filled));
         chunk.push(head);
         filled += head.len();
         rest = tail;
         if filled == CHUNK {
            out.push(mem::take(&mut chunk));
            filled = 0;
         }
      }
   }
   if !chunk.is_empty() {
      out.push(chunk);
   }
}

/// The digests of `chunks` in order. Chunks are hashed independently, so on
/// native targets threads take them one at a time from a shared index.
fn digest_chunks(hash: Hash, chunks: &[Vec<&[u8]>]) -> Result<Vec<Vec<u8>>, Error> {
   let threads = if cfg!(target_arch = "wasm32") {
      1
   } else {
      thread::available_parallelism().map_or(1, NonZero::get)
   };
   let next = AtomicUsize::new(0);
   let work = || {
      let mut done = Vec::new();
      loop {
         let index = next.fetch_add(1, Ordering::Relaxed);
         let Some(chunk) = chunks.get(index) else {
            return Ok::<_, Error>(done);
         };
         done.push((index, hash.chunk(chunk)?));
      }
   };
   let mut done = thread::scope(|scope| {
      // A thread the OS refuses leaves its share to the others, this one
      // included.
      let workers = (1..threads.min(chunks.len()))
         .filter_map(|_| thread::Builder::new().spawn_scoped(scope, work).ok())
         .collect::<Vec<_>>();
      let mut done = work()?;
      for worker in workers {
         done.extend(
            worker
               .join()
               .unwrap_or_else(|panic| panic::resume_unwind(panic))?,
         );
      }
      Ok::<_, Error>(done)
   })?;
   done.sort_unstable_by_key(|&(index, _)| index);
   Ok(done.into_iter().map(|(_, digest)| digest).collect())
}

/// `bytes` behind its u32 length.
fn prefixed(bytes: &[u8]) -> Result<Vec<u8>, Error> {
   Ok([&le32(bytes.len())?[..], bytes].concat())
}
