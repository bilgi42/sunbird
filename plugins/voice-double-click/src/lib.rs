use std::cell::RefCell;

use sunbird::plugin::{
   log::{
      Level,
      write,
   },
   tweaks::{
      Held,
      take,
   },
};
use sunbird_sdk::Tweak;

thread_local! {
   static HELD: RefCell<Option<Held>> = const { RefCell::new(None) };
}

struct VoiceDoubleClick;

#[sunbird_sdk::plugin(
   platform: "desktop",
   grants: [],
   description: "Joins a voice channel on a double click instead of a single one (Desktop)",
   version: "0.1.0",
   author: "bilgi42",
)]
impl Plugin for VoiceDoubleClick {
   async fn init() -> Result<(), String> {
      match take(Tweak::VoiceDoubleClick.name()) {
         Ok(held) => HELD.set(Some(held)),
         Err(err) => {
            write(
               Level::Warn,
               &format!("A single click still joins voice here: {}", err.name()),
            )
         },
      }
      Ok(())
   }
}
