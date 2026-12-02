use std::{
   cell::RefCell,
   collections::BTreeMap,
};

use sunbird::plugin::{
   gateway::{
      Filter,
      Payload,
      Subscription,
      subscribe,
   },
   json::Value,
   log::{
      Level,
      write,
   },
   settings::{
      Kind,
      Spec,
      Value as SettingValue,
      define,
      get,
   },
   stores::{
      Cell,
      sql,
   },
   ui::{
      Mounted,
      set_folder_icon,
   },
};
use sunbird_sdk::Event;

/// How many server names label a folder that has no name of its own.
const NAMED_SERVERS: usize = 3;
/// Carries the user's settings, folders included, when they change. The SDK's
/// `Event` does not name it.
const SETTINGS_UPDATE: &str = "USER_SETTINGS_PROTO_UPDATE";

#[derive(Clone, Copy, sunbird_sdk::Tag)]
enum Hook {
   ReadySupplemental,
   SettingsUpdate,
}

/// A server folder from the user's settings, and what its row is titled.
#[derive(PartialEq, Eq)]
struct Folder {
   id:    u64,
   title: String,
}

#[derive(Default)]
struct State {
   folders:   Vec<Folder>,
   /// The picture each folder shows, by folder id.
   shown:     BTreeMap<u64, (String, Mounted)>,
   /// How many refreshes have started, so only the latest commits.
   refreshes: u64,
}

thread_local! {
   static STATE: RefCell<State> = RefCell::default();
   static SUBSCRIPTIONS: RefCell<Vec<Subscription>> = const { RefCell::new(Vec::new()) };
}

fn key(folder: u64) -> String {
   format!("folder-{folder}")
}

fn text(cell: Option<&Cell>) -> Option<String> {
   match cell? {
      Cell::Text(text) => Some(text.clone()),
      Cell::Integer(value) => Some(value.to_string()),
      _ => None,
   }
}

/// The digits a cache key ends in, which name its row.
fn plain(id: &str) -> Option<String> {
   let text = id.rsplit(':').next().unwrap_or(id);
   if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
      return None;
   }
   let stripped = text.trim_start_matches('0');
   Some(if stripped.is_empty() { "0" } else { stripped }.to_owned())
}

/// `entry[key]`, or the `value` inside it, as protobuf wrapper types spell it.
fn field(entry: &Value, key: &str) -> Option<Value> {
   let found = entry.get(key)?;
   Some(found.get("value").unwrap_or(found))
}

fn id_of(value: &Value) -> Option<u64> {
   value
      .integer()
      .map(i64::cast_unsigned)
      .or_else(|| value.unsigned())
}

/// A folder as the user's settings list it.
struct Listed {
   id:     u64,
   name:   Option<String>,
   guilds: Vec<String>,
}

/// Every folder in `settings`. Entries without an id are servers outside any
/// folder.
fn folders_in(settings: &Value) -> Vec<Listed> {
   let Some(list) = settings.get("guild_folders") else {
      return Vec::new();
   };
   let entries = list
      .get("folders")
      .map_or_else(|| list.items(), |folders| folders.items());
   entries
      .iter()
      .filter_map(|entry| {
         let id = id_of(&field(entry, "id")?)?;
         let name = field(entry, "name")
            .and_then(|name| name.text())
            .filter(|name| !name.trim().is_empty());
         let guilds = entry
            .get("guild_ids")
            .map_or_else(Vec::new, |ids| ids.items())
            .iter()
            .filter_map(|guild| id_of(guild).map(|guild| guild.to_string()))
            .collect();
         Some(Listed { id, name, guilds })
      })
      .collect()
}

async fn server_names() -> Result<BTreeMap<String, String>, String> {
   let rows = sql(
      "SELECT k, json_extract(CAST(v AS TEXT), '$.properties.name') FROM guilds".to_owned(),
      Vec::new(),
   )
   .await?;
   Ok(rows
      .rows
      .iter()
      .filter_map(|row| {
         let id = plain(&text(row.first())?)?;
         Some((id, text(row.get(1)).filter(|name| !name.is_empty())?))
      })
      .collect())
}

async fn read_folders() -> Result<Vec<Folder>, String> {
   let rows = sql(
      "SELECT CAST(v AS TEXT) FROM user_settings_proto WHERE k = ?".to_owned(),
      vec!["settings.v2".to_owned()],
   )
   .await?;
   // Before Discord first connects there is no row.
   let Some(row) = rows.rows.first() else {
      return Ok(Vec::new());
   };
   let settings = text(row.first())
      .and_then(|json| Value::parse(&json))
      .ok_or("the cached settings are not JSON")?;
   let found = folders_in(&settings);
   let names = if found.iter().any(|folder| folder.name.is_none()) {
      server_names().await?
   } else {
      BTreeMap::new()
   };
   Ok(found
      .into_iter()
      .enumerate()
      .map(|(index, listed)| {
         let title = listed.name.unwrap_or_else(|| {
            let servers = listed
               .guilds
               .iter()
               .filter_map(|guild| names.get(guild).map(String::as_str))
               .take(NAMED_SERVERS)
               .collect::<Vec<_>>();
            if servers.is_empty() {
               format!("Folder {}", index + 1)
            } else {
               servers.join(", ")
            }
         });
         Folder {
            id: listed.id,
            title,
         }
      })
      .collect())
}

fn define_settings() {
   let specs = STATE.with_borrow(|state| {
      state
         .folders
         .iter()
         .map(|folder| {
            Spec {
               key:         key(folder.id),
               title:       folder.title.clone(),
               description: Some(
                  "A link to a picture (http or https) to show in place of this folder's server \
                   icons. Leave empty for Discord's own."
                     .to_owned(),
               ),
               kind:        Kind::Text(String::new()),
            }
         })
         .collect::<Vec<_>>()
   });
   define(&specs);
}

/// Shows each folder's picture as its setting holds it, and takes down the
/// rest.
fn apply() {
   STATE.with_borrow_mut(|state| {
      let wanted = state
         .folders
         .iter()
         .filter_map(|folder| {
            match get(&key(folder.id)) {
               SettingValue::Text(url) if !url.trim().is_empty() => {
                  Some((folder.id, url.trim().to_owned()))
               },
               _ => None,
            }
         })
         .collect::<BTreeMap<_, _>>();
      state
         .shown
         .retain(|folder, (url, _)| wanted.get(folder) == Some(url));
      for (folder, url) in wanted {
         if state.shown.contains_key(&folder) {
            continue;
         }
         match set_folder_icon(folder, &url) {
            Ok(mounted) => {
               state.shown.insert(folder, (url, mounted));
            },
            Err(err) => {
               write(
                  Level::Warn,
                  &format!("a folder picture was refused: {}", err.name()),
               );
            },
         }
      }
   });
}

/// Reads the folders again, retitles the settings when they changed, and
/// shows the pictures, unless a newer refresh started meanwhile.
async fn refresh() {
   let started = STATE.with_borrow_mut(|state| {
      state.refreshes += 1;
      state.refreshes
   });
   let read = read_folders().await;
   if STATE.with_borrow(|state| state.refreshes != started) {
      return;
   }
   match read {
      Ok(folders) => {
         let changed = STATE.with_borrow_mut(|state| {
            let changed = state.folders != folders;
            state.folders = folders;
            changed
         });
         if changed {
            define_settings();
         }
      },
      Err(err) => {
         write(
            Level::Warn,
            &format!("could not read the server folders: {err}"),
         );
      },
   }
   apply();
}

struct CustomFolderIcons;

#[sunbird_sdk::plugin(
   tags: Hook,
   grants: [gateway, http],
   description: "Shows a picture from a link in place of a server folder's grid of server icons (Desktop, links only)",
   version: "1.0.0",
   author: "bilgi42",
   min_sunbird: "2026.12.01.2113",
)]
impl Plugin for CustomFolderIcons {
   async fn init() -> Result<(), String> {
      let all = Filter {
         channel: None,
         guild:   None,
         author:  None,
      };
      // The cache may not hold the account's settings until Discord connects,
      // and a folder made later arrives as a settings update.
      let events = [
         (Hook::ReadySupplemental, Event::ReadySupplemental.name()),
         (Hook::SettingsUpdate, SETTINGS_UPDATE),
      ];
      let subscriptions = events
         .into_iter()
         .filter_map(|(tag, event)| {
            subscribe(tag.into(), event, all)
               .map_err(|err| {
                  write(
                     Level::Warn,
                     &format!("no refresh on {event}: {}", err.name()),
                  );
               })
               .ok()
         })
         .collect();
      SUBSCRIPTIONS.set(subscriptions);
      define_settings();
      refresh().await;
      Ok(())
   }

   async fn gateway_event(_tag: Hook, _payload: &Payload) {
      refresh().await;
   }

   async fn setting_changed(_key: String, _value: SettingValue) {
      refresh().await;
   }
}
