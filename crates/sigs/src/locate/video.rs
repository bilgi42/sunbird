//! The software video decoders Linux playback allows under its hardware ones.

use phoenix_hook::image::Image;

use crate::{
   Found,
   index::{
      Func,
      Index,
      Op,
      flow::{
         self,
         Val,
      },
   },
   one,
};

/// The allowed `(plugin, element)` fallbacks, in Discord's order.
const FALLBACKS: [(&[u8], &[u8]); 3] = [
   (b"vpx", b"vp8dec"),
   (b"vpx", b"vp9dec"),
   (b"dav1d", b"dav1ddec"),
];
/// The other table `contains` checks: the demuxers, parsers and audio
/// decoders playback allows.
const ALLOWLIST_LEN: u64 = 22;
/// A `(&str, &str)`: two pointer and length pairs.
const ENTRY: usize = 32;

/// The fallback table and the `<[(&str, &str)]>::contains` that checks a
/// `GStreamer` `(plugin, element)` against it.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct VideoFallbacks {
   /// `[(plugin, element); 3]`, ending in `("dav1d", "dav1ddec")`.
   pub table:    usize,
   /// `fn(key: &(&str, &str), table, len) -> bool`.
   pub contains: usize,
}

/// The table and `contains`.
///
/// Every check of the table loads it into the second argument with the length
/// 3 in the third, then calls `contains`. Every caller of `contains` passes 3
/// or the allowlist's 22, so the hook lands on the playback allowlist's check
/// alone.
pub fn video_fallbacks(ix: &Index<'_>) -> Found<VideoFallbacks> {
   let table = fallback_table(ix.image)?;
   let checks = calls_passing(ix, ix.loaders(table..table + 1), |passed| {
      passed == Val::Addr(table)
   })?;
   if checks.is_empty() {
      return Err(format!(
         "no call passes the video fallback table {table:#x}"
      ));
   }
   let mut callees = checks
      .iter()
      .map(|call| {
         if call.len == Val::Imm(FALLBACKS.len() as u64) {
            Ok(call.callee)
         } else {
            Err(format!(
               "{:#x} checks the video fallbacks with length {:?}",
               call.site, call.len
            ))
         }
      })
      .collect::<Found<Vec<_>>>()?;
   callees.sort_unstable();
   callees.dedup();
   let contains = one("video fallback contains", &callees)?;
   let sites = ix.call_sites(contains);
   // Every table check is one of these calls, so the constraint below covers
   // them rather than an empty list.
   if let Some(missing) = checks.iter().find(|call| !sites.contains(&call.site)) {
      return Err(format!(
         "{:#x} is no call site of {contains:#x}",
         missing.site
      ));
   }
   let mut users = sites
      .iter()
      .filter_map(|&site| ix.function(site))
      .collect::<Vec<_>>();
   users.sort_unstable_by_key(|func| func.start);
   users.dedup_by_key(|func| func.start);
   let calls = calls_passing(ix, users, |_| true)?
      .into_iter()
      .filter(|call| call.callee == contains)
      .collect::<Vec<_>>();
   if calls.len() != sites.len() {
      return Err(format!(
         "{} of {contains:#x}'s {} calls decode",
         calls.len(),
         sites.len()
      ));
   }
   if let Some(other) = calls.iter().find(|call| {
      call.len != Val::Imm(FALLBACKS.len() as u64) && call.len != Val::Imm(ALLOWLIST_LEN)
   }) {
      return Err(format!(
         "{:#x} calls {contains:#x} with length {:?}, not an allowlist check",
         other.site, other.len
      ));
   }
   crate::locate::entry_hookable(ix, contains)?;
   Ok(VideoFallbacks {
      table,
      contains,
   })
}

/// The `[(&str, &str); 3]` holding [`FALLBACKS`], found through its
/// relocated string slices.
fn fallback_table(image: &Image<'_>) -> Found<usize> {
   // The length is checked before the read, since a slot that isn't a slice
   // can hold any length and `Image::read` adds it to the offset unchecked.
   let holds = |slot: usize, text: &[u8]| {
      image.read_usize(slot + 8) == Some(text.len())
         && image
            .read_usize(slot)
            .and_then(|ptr| image.read(ptr, text.len()))
            == Some(text)
   };
   let is_table = |table: usize| {
      FALLBACKS
         .iter()
         .enumerate()
         .all(|(index, &(plugin, element))| {
            let entry = table + index * ENTRY;
            holds(entry, plugin) && holds(entry + 16, element)
         })
   };
   let last = (FALLBACKS.len() - 1) * ENTRY + 16;
   let mut tables = image
      .find_data(b"dav1ddec")
      .into_iter()
      .flat_map(|name| image.pointers_to(name))
      .filter_map(|slot| slot.checked_sub(last))
      .filter(|&table| is_table(table))
      .collect::<Vec<_>>();
   tables.sort_unstable();
   tables.dedup();
   one("video fallback table", &tables)
}

/// A direct call and what its third argument, the length, holds.
struct Check {
   site:   usize,
   callee: usize,
   len:    Val,
}

/// The direct calls in `funcs` whose second argument passes `keep`.
fn calls_passing<'ix>(
   ix: &'ix Index<'ix>,
   funcs: impl IntoIterator<Item = Func<'ix>>,
   keep: impl Fn(Val) -> bool,
) -> Found<Vec<Check>> {
   let table_arg = ix.isa.arg(1).ok_or("no register for the table")?;
   let len_arg = ix.isa.arg(2).ok_or("no register for the length")?;
   let mut checks = Vec::new();
   for func in funcs {
      flow::walk(ix.isa, &func.flat_steps(), |_, step, regs| {
         let Op::Call(callee) = step.op else {
            return;
         };
         if keep(regs[usize::from(table_arg)]) {
            checks.push(Check {
               site: step.at,
               callee,
               len: regs[usize::from(len_arg)],
            });
         }
      });
   }
   Ok(checks)
}
