//! Categories of DMs pinned at the top of the DM list, each under a header
//! that opens and closes it, kept per account on this device.

use std::cell::RefCell;

use exports::sunbird::plugin::ui_handler::Event;
use sunbird::plugin::{
   host::{
      current_user,
      defer,
      sleep,
   },
   settings::{
      self,
      Kind,
      Spec,
   },
   storage,
   types::{
      Icon,
      Place,
   },
   ui::{
      Action,
      Align,
      Button,
      ButtonStyle,
      Choice,
      Component,
      Dialog,
      DialogSize,
      DmSection,
      DmSections,
      Input,
      InputStyle,
      MenuAction,
      Mounted,
      Node,
      Select,
      SelectEntry,
      Space,
      Stack,
      Text,
      TextStyle,
      add_dm_menu_action,
      add_dm_sections,
      open_dialog,
      open_page,
      toast,
   },
};

#[derive(Clone, sunbird_sdk::ToJson, sunbird_sdk::FromJson)]
struct Category {
   id:        u32,
   name:      String,
   /// 0xRRGGBB.
   color:     Option<u32>,
   #[json(default)]
   collapsed: bool,
   #[json(default)]
   channels:  Vec<u64>,
}

#[derive(Default, sunbird_sdk::ToJson, sunbird_sdk::FromJson)]
struct Saved {
   /// The id the next category gets, so a tag never names two categories.
   #[json(default)]
   next:       u32,
   #[json(default)]
   categories: Vec<Category>,
}

/// The DM menu rows.
const PIN: u32 = 1;
const UNPIN: u32 = 2;
/// The new category dialog.
const NEW: u32 = 10;
const NEW_NAME: u32 = 11;
const NEW_COLOR: u32 = 12;
const CREATE: u32 = 13;
const CANCEL: u32 = 14;
/// The page listing the categories, and its button making one.
const PAGE: u32 = 20;
const PAGE_NEW: u32 = 21;
/// Each category's tags start here, `PER` apart: its header, then its row on
/// the page.
const CATEGORY: u32 = 1000;
const PER: u32 = 8;
const HEADER: u32 = 0;
const NAME: u32 = 1;
const COLOR: u32 = 2;
const UP: u32 = 3;
const DOWN: u32 = 4;
const DELETE: u32 = 5;

const MANAGE_KEY: &str = "manage";
const LONGEST_NAME: usize = 40;
/// How often a switch to another account is looked for.
const ACCOUNT_POLL_MS: u32 = 3000;

const COLORS: [(&str, &str, Option<u32>); 7] = [
   ("none", "No color", None),
   ("blurple", "Blurple", Some(0x5865_F2)),
   ("green", "Green", Some(0x57F2_87)),
   ("yellow", "Yellow", Some(0xFEE7_5C)),
   ("fuchsia", "Fuchsia", Some(0xEB45_9E)),
   ("red", "Red", Some(0xED42_45)),
   ("white", "White", Some(0xFFFF_FF)),
];

/// The new category dialog, and the DM it pins once made.
struct Draft {
   _dialog: Mounted,
   name:    String,
   color:   Option<u32>,
   pin:     Option<u64>,
}

#[derive(Default)]
struct State {
   /// The signed-in account the categories are read for.
   account:  Option<u64>,
   saved:    Saved,
   sections: Option<DmSections>,
   pin:      Option<Action>,
   _unpin:   Option<Action>,
   draft:    Option<Draft>,
   page:     Option<(Mounted, Node, Node)>,
}

thread_local! {
   static STATE: RefCell<State> = RefCell::new(State::default());
}

fn key(account: u64) -> String {
   format!("categories-{account}")
}

fn color_value(color: Option<u32>) -> &'static str {
   COLORS
      .iter()
      .find(|entry| entry.2 == color)
      .map_or("none", |entry| entry.0)
}

fn color_named(value: &str) -> Option<u32> {
   COLORS.iter().find(|entry| entry.0 == value).and_then(|entry| entry.2)
}

/// Reads the signed-in account's categories when it changed, and draws them.
fn follow_account() {
   let account = current_user();
   let changed = STATE.with_borrow(|state| state.account != account);
   if !changed {
      return;
   }
   let saved = account
      .and_then(|account| storage::get(&key(account)))
      .and_then(|raw| Saved::parse(&raw))
      .unwrap_or_default();
   STATE.with_borrow_mut(|state| {
      state.account = account;
      state.saved = saved;
      state.page = None;
      state.draft = None;
   });
   changed_categories();
}

/// Saves the categories and draws them in the DM list, the menu and the page.
fn save() {
   store();
   changed_categories();
}

/// Saves the categories and draws them in the DM list and the menu, leaving
/// the page as it is, so an input on it keeps its focus.
fn save_quietly() {
   store();
   draw();
}

fn store() {
   STATE.with_borrow(|state| {
      if let Some(account) = state.account
         && storage::set(&key(account), &state.saved.to_json()).is_err()
      {
         toast("Could not save your pinned DMs");
      }
   });
}

fn changed_categories() {
   draw();
   redraw_page();
}

/// Draws the categories in the DM list and the menu.
fn draw() {
   let sections = STATE.with_borrow(|state| {
      state
         .saved
         .categories
         .iter()
         .map(|category| {
            DmSection {
               tag:       CATEGORY + category.id * PER + HEADER,
               name:      category.name.clone(),
               color:     category.color,
               collapsed: category.collapsed,
               channels:  category.channels.clone(),
            }
         })
         .collect::<Vec<_>>()
   });
   STATE.with_borrow_mut(|state| {
      if let Some(held) = &state.sections {
         held.update(&sections);
      } else {
         match add_dm_sections(&sections) {
            Ok(held) => state.sections = Some(held),
            Err(err) => {
               sunbird::plugin::log::write(
                  sunbird::plugin::log::Level::Warn,
                  &format!("pin-dms: no DM sections: {}", err.name()),
               );
            },
         }
      }
   });
   register_pin();
}

/// The "Pin to" submenu, one row per category and one making a new one. A
/// submenu keeps the rows it was registered with, so a change registers it
/// anew.
fn register_pin() {
   let children = STATE.with_borrow(|state| {
      state
         .saved
         .categories
         .iter()
         .map(|category| choice(&category.name, None))
         .chain(std::iter::once(choice("New Category", Some("PlusSmall"))))
         .collect::<Vec<_>>()
   });
   let action = add_dm_menu_action(PIN, &MenuAction {
      row: choice("Pin to Category", Some("Pin")),
      priority: 0,
      conditional: false,
      children,
   })
   .ok();
   STATE.with_borrow_mut(|state| state.pin = action);
}

fn choice(label: &str, icon: Option<&str>) -> Choice {
   Choice {
      label:  label.to_owned(),
      icon:   icon.map(|icon| Icon::Mana(icon.to_owned())),
      danger: false,
   }
}

/// Moves `channel` into category `at`, out of any other.
fn pin(channel: u64, at: usize) {
   STATE.with_borrow_mut(|state| {
      for category in &mut state.saved.categories {
         category.channels.retain(|&pinned| pinned != channel);
      }
      if let Some(category) = state.saved.categories.get_mut(at) {
         category.channels.push(channel);
      }
   });
   save();
}

fn unpin(channel: u64) {
   STATE.with_borrow_mut(|state| {
      for category in &mut state.saved.categories {
         category.channels.retain(|&pinned| pinned != channel);
      }
   });
   save();
}

fn pinned(channel: u64) -> bool {
   STATE.with_borrow(|state| {
      state
         .saved
         .categories
         .iter()
         .any(|category| category.channels.contains(&channel))
   })
}

/// `name` trimmed, or why it can't name a category.
fn clean(name: &str) -> Result<String, &'static str> {
   let name = name.trim();
   if name.is_empty() {
      return Err("Name the category first");
   }
   Ok(name.chars().take(LONGEST_NAME).collect())
}

fn new_category(name: String, color: Option<u32>) -> usize {
   STATE.with_borrow_mut(|state| {
      let id = state.saved.next;
      state.saved.next = id.wrapping_add(1);
      state.saved.categories.push(Category {
         id,
         name,
         color,
         collapsed: false,
         channels: Vec::new(),
      });
      state.saved.categories.len() - 1
   })
}

const fn stack(gap: Space, align: Align) -> Stack {
   Stack {
      gap,
      align,
      wrap: false,
   }
}

fn text(value: &str, style: TextStyle) -> Component {
   Component::Text(Text {
      value: value.to_owned(),
      style,
      color: None,
   })
}

fn button(tag: u32, label: &str, style: ButtonStyle) -> Result<Node, String> {
   Node::create(tag, &Component::Button(Button {
      label: label.to_owned(),
      icon: None,
      style,
      active: false,
      disabled: false,
   }))
   .map_err(|err| err.name().to_owned())
}

fn colors(tag: u32, color: Option<u32>) -> Result<Node, String> {
   Node::create_select(tag, &Select {
      entries:  COLORS
         .iter()
         .map(|&(value, label, _)| {
            SelectEntry {
               value: value.to_owned(),
               label: label.to_owned(),
            }
         })
         .collect(),
      selected: Some(color_value(color).to_owned()),
   })
   .map_err(|err| err.name().to_owned())
}

/// The dialog naming a new category, which pins `pin` into it once made.
fn open_new(pin: Option<u64>) -> Result<(), String> {
   let ui = |err: sunbird::plugin::ui::UiError| err.name().to_owned();
   let root = Node::create(NEW, &Component::Column(stack(Space::Sm, Align::Stretch))).map_err(ui)?;
   root.insert(&Node::create(0, &text("Name", TextStyle::Label)).map_err(ui)?, None);
   let name = Node::create(NEW_NAME, &Component::Input(Input {
      initial:     String::new(),
      placeholder: "Friends, Work, Projects".to_owned(),
      style:       InputStyle::Plain,
      multiline:   false,
   }))
   .map_err(ui)?;
   root.insert(&name, None);
   root.insert(&Node::create(0, &text("Color", TextStyle::Label)).map_err(ui)?, None);
   root.insert(&colors(NEW_COLOR, None)?, None);
   let footer = Node::create(0, &Component::Row(stack(Space::Sm, Align::End))).map_err(ui)?;
   footer.insert(&button(CANCEL, "Cancel", ButtonStyle::Secondary)?, None);
   footer.insert(&button(CREATE, "Create", ButtonStyle::Primary)?, None);
   let dialog = open_dialog(
      &Dialog {
         title:    "New Category".to_owned(),
         subtitle: Some("Pinned DMs show under it at the top of the DM list".to_owned()),
         size:     DialogSize::Small,
      },
      &root,
      Some(&footer),
   )
   .map_err(ui)?;
   STATE.with_borrow_mut(|state| {
      state.draft = Some(Draft {
         _dialog: dialog,
         name: String::new(),
         color: None,
         pin,
      });
   });
   Ok(())
}

fn create() {
   let Some(draft) = STATE.with_borrow_mut(|state| state.draft.take()) else {
      return;
   };
   let name = match clean(&draft.name) {
      Ok(name) => name,
      Err(reason) => {
         toast(reason);
         STATE.with_borrow_mut(|state| state.draft = Some(draft));
         return;
      },
   };
   let at = new_category(name, draft.color);
   if let Some(channel) = draft.pin {
      pin(channel, at);
   } else {
      save();
   }
}

/// The page renaming, recoloring, moving and deleting categories.
fn open_manage() -> Result<(), String> {
   let ui = |err: sunbird::plugin::ui::UiError| err.name().to_owned();
   let root = Node::create(PAGE, &Component::Column(stack(Space::Md, Align::Stretch))).map_err(ui)?;
   let list = rows()?;
   root.insert(&list, None);
   root.insert(&button(PAGE_NEW, "New Category", ButtonStyle::Secondary)?, None);
   let mounted = open_page("Pinned DMs", &root).map_err(ui)?;
   STATE.with_borrow_mut(|state| state.page = Some((mounted, root, list)));
   Ok(())
}

fn rows() -> Result<Node, String> {
   let ui = |err: sunbird::plugin::ui::UiError| err.name().to_owned();
   let list = Node::create(0, &Component::Column(stack(Space::Md, Align::Stretch))).map_err(ui)?;
   let categories = STATE.with_borrow(|state| {
      state
         .saved
         .categories
         .iter()
         .map(|category| (category.id, category.name.clone(), category.color, category.channels.len()))
         .collect::<Vec<_>>()
   });
   if categories.is_empty() {
      let empty = "No categories yet. Right click a DM and pick Pin to Category.";
      list.insert(&Node::create(0, &text(empty, TextStyle::Muted)).map_err(ui)?, None);
   }
   for (id, name, color, count) in categories {
      let tag = CATEGORY + id * PER;
      let row = Node::create(0, &Component::Row(stack(Space::Sm, Align::Center))).map_err(ui)?;
      let input = Node::create(tag + NAME, &Component::Input(Input {
         initial:     name,
         placeholder: "Category name".to_owned(),
         style:       InputStyle::Plain,
         multiline:   false,
      }))
      .map_err(ui)?;
      row.insert(&input, None);
      row.insert(&colors(tag + COLOR, color)?, None);
      let pinned = format!("{count} DM{}", if count == 1 { "" } else { "s" });
      row.insert(&Node::create(0, &text(&pinned, TextStyle::Muted)).map_err(ui)?, None);
      row.insert(&button(tag + UP, "Up", ButtonStyle::Ghost)?, None);
      row.insert(&button(tag + DOWN, "Down", ButtonStyle::Ghost)?, None);
      row.insert(&button(tag + DELETE, "Delete", ButtonStyle::Danger)?, None);
      list.insert(&row, None);
   }
   Ok(list)
}

fn redraw_page() {
   let Some(list) = STATE.with_borrow(|state| state.page.is_some()).then(rows).and_then(Result::ok)
   else {
      return;
   };
   STATE.with_borrow_mut(|state| {
      if let Some((_, root, old)) = state.page.as_mut() {
         root.insert(&list, Some(&*old));
         root.remove(old);
         *old = list;
      }
   });
}

/// The category whose tags `tag` is among, and which of them.
fn category_of(tag: u32) -> Option<(usize, u32)> {
   let id = tag.checked_sub(CATEGORY)? / PER;
   let which = (tag - CATEGORY) % PER;
   STATE.with_borrow(|state| {
      let at = state.saved.categories.iter().position(|category| category.id == id)?;
      Some((at, which))
   })
}

fn edit(at: usize, which: u32, event: Event) {
   // Typing a name or picking a color leaves the page alone, which would
   // otherwise take the input's focus.
   let mut redraw = false;
   STATE.with_borrow_mut(|state| {
      let categories = &mut state.saved.categories;
      match (which, event) {
         (HEADER, Event::Press) => {
            if let Some(category) = categories.get_mut(at) {
               category.collapsed = !category.collapsed;
            }
         },
         (NAME, Event::Input(name) | Event::Submit(name)) => {
            if let (Some(category), Ok(name)) = (categories.get_mut(at), clean(&name)) {
               category.name = name;
            }
         },
         (COLOR, Event::Input(value)) => {
            if let Some(category) = categories.get_mut(at) {
               category.color = color_named(&value);
            }
         },
         (UP, Event::Press) if at > 0 => {
            categories.swap(at, at - 1);
            redraw = true;
         },
         (DOWN, Event::Press) if at + 1 < categories.len() => {
            categories.swap(at, at + 1);
            redraw = true;
         },
         (DELETE, Event::Press) => {
            categories.remove(at);
            redraw = true;
         },
         _ => {},
      }
   });
   if redraw { save() } else { save_quietly() }
}

struct PinDms;

#[sunbird_sdk::plugin(
   platform: ["linux-x86_64"],
   grants: [],
   description: "Pins DMs into your own categories at the top of the DM list (x86-64 Linux)",
   version: "0.1.0",
   author: "Bilgi, port of Vencord's PinDMs",
)]
impl Plugin for PinDms {
   async fn init() -> Result<(), String> {
      settings::define(&[Spec {
         key:         MANAGE_KEY.to_owned(),
         title:       "Categories".to_owned(),
         description: Some("Rename, recolor, reorder or delete them".to_owned()),
         kind:        Kind::Button(Some(Icon::Mana("Pin".to_owned()))),
      }]);
      let unpin = add_dm_menu_action(UNPIN, &MenuAction {
         row:         choice("Unpin", Some("PinUprightSlash")),
         priority:    1,
         conditional: true,
         children:    Vec::new(),
      })
      .map_err(|err| format!("DM menus are unavailable: {}", err.name()))?;
      STATE.with_borrow_mut(|state| state._unpin = Some(unpin));
      follow_account();
      defer(0, 0);
      Ok(())
   }

   async fn deferred(_tag: u32, _id: u64) {
      loop {
         sleep(ACCOUNT_POLL_MS).await;
         follow_account();
      }
   }

   async fn setting_pressed(key: String) {
      if key == MANAGE_KEY
         && let Err(err) = open_manage()
      {
         toast(&format!("Could not open the categories: {err}"));
      }
   }

   fn dm_menu_action_visible(tag: u32, channel: u64) -> bool {
      tag != UNPIN || pinned(channel)
   }

   async fn dm_menu_action(tag: u32, child: Option<u32>, channel: u64) {
      follow_account();
      match (tag, child) {
         (UNPIN, _) => unpin(channel),
         (PIN, Some(child)) => {
            let count = STATE.with_borrow(|state| state.saved.categories.len());
            let at = usize::try_from(child).unwrap_or(usize::MAX);
            if at < count {
               pin(channel, at);
            } else if let Err(err) = open_new(Some(channel)) {
               toast(&format!("Could not open the dialog: {err}"));
            }
         },
         _ => {},
      }
   }

   async fn ui_event(tag: u32, event: Event, _place: Place) {
      match (tag, event) {
         (NEW_NAME, Event::Input(name)) => {
            STATE.with_borrow_mut(|state| {
               if let Some(draft) = state.draft.as_mut() {
                  draft.name = name;
               }
            });
         },
         (NEW_NAME, Event::Submit(name)) => {
            STATE.with_borrow_mut(|state| {
               if let Some(draft) = state.draft.as_mut() {
                  draft.name = name;
               }
            });
            create();
         },
         (NEW_COLOR, Event::Input(value)) => {
            STATE.with_borrow_mut(|state| {
               if let Some(draft) = state.draft.as_mut() {
                  draft.color = color_named(&value);
               }
            });
         },
         (CREATE, Event::Press) => create(),
         (CANCEL, Event::Press) | (NEW, Event::Dismissed) => {
            STATE.with_borrow_mut(|state| state.draft = None);
         },
         (PAGE, Event::Dismissed) => STATE.with_borrow_mut(|state| state.page = None),
         (PAGE_NEW, Event::Press) => {
            if let Err(err) = open_new(None) {
               toast(&format!("Could not open the dialog: {err}"));
            }
         },
         (tag, event) => {
            if let Some((at, which)) = category_of(tag) {
               edit(at, which, event);
            }
         },
      }
   }
}
