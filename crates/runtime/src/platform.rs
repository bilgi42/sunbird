//! What a platform crate gives the core: its HTTP stack, its view of
//! Phoenix's cache, its share of the `phoenix` API and its way of telling the
//! user things. `phoenix-runtime-mobile` and `phoenix-runtime-desktop`
//! implement it and pass it to [`crate::start`].

use std::{
   ffi::c_void,
   path::Path,
   str::FromStr,
};

use phoenix_hook::image::Image;
use rquickjs::{
   Ctx,
   Object,
};

use crate::{
   discord::{
      Authorization,
      DiscordError,
   },
   fetch::{
      FetchError,
      Request,
      Response,
   },
   permissions::Permissions,
   remote,
   store::{
      Rows,
      StoreError,
   },
   update::{
      Slot,
      Update,
   },
};

/// Where a wasm plugin's button goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountSlot {
   ComposerActions,
   HeaderActions,
   ServerList,
}

#[derive(Clone, Debug)]
pub enum IconSpec {
   /// A Mana icon by its name in the running build.
   Mana(String),
   Svg(String),
   Url(String),
}

/// A wasm plugin's button, as the platform draws it.
#[derive(Clone, Debug)]
pub struct ButtonSpec {
   pub label:    String,
   pub icon:     Option<IconSpec>,
   /// Drawn in the accent tint, like a toggle that is on.
   pub active:   bool,
   pub disabled: bool,
}

/// A bar filled to `value` (0 to 1), with `start` and `end` under its ends.
#[derive(Clone, Debug)]
pub struct ProgressSpec {
   pub value: f32,
   pub start: String,
   pub end:   String,
}

/// A button on a wasm plugin's user panel. A press reaches
/// [`crate::wasm_button_pressed`] with its `id`.
#[derive(Clone, Debug)]
pub struct PanelButtonSpec {
   pub id:     u64,
   pub label:  String,
   pub icon:   Option<IconSpec>,
   pub active: bool,
}

/// A wasm plugin's panel above the account row, as the platform draws it.
#[derive(Clone, Debug)]
pub struct PanelSpec {
   /// Drawn square before the title and subtitle.
   pub image:    Option<String>,
   pub title:    String,
   pub subtitle: String,
   pub progress: Option<ProgressSpec>,
   pub buttons:  Vec<PanelButtonSpec>,
}

/// Why the platform could not do what a wasm plugin asked.
#[derive(Clone, Copy, Debug)]
pub enum UiRefusal {
   NotOnThisPlatform,
   NotFoundInThisBuild,
   Failed,
}

/// A switch that stays on while any plugin holds it.
#[derive(Clone, Copy, Debug)]
pub enum Tweak {
   HideFriendRequestCount,
   HideMessageRequestCount,
   KeepDmCalls,
   NoAfkMove,
   SaveAvatars,
   FavoriteMedia,
   CollapseChannels,
   StayAfterForward,
   NoHaptics,
   SpotifyKeepPlayingInVoice,
   SpotifyKeepActivityWhenIdle,
   UnlockStreamQuality,
   /// The message hover bar shows this many quick reactions.
   QuickReactions(u8),
}

/// The name of [`Tweak::QuickReactions`] before its count, like
/// `quick-reactions-5`.
const QUICK_REACTIONS: &str = "quick-reactions-";

/// The names wasm plugins take tweaks by, in `tweaks.take`.
impl FromStr for Tweak {
   type Err = ();

   fn from_str(name: &str) -> Result<Self, ()> {
      Ok(match name {
         "hide-friend-request-count" => Self::HideFriendRequestCount,
         "hide-message-request-count" => Self::HideMessageRequestCount,
         "keep-dm-calls" => Self::KeepDmCalls,
         "no-afk-move" => Self::NoAfkMove,
         "save-avatars" => Self::SaveAvatars,
         "favorite-media" => Self::FavoriteMedia,
         "collapse-channels" => Self::CollapseChannels,
         "stay-after-forward" => Self::StayAfterForward,
         "no-haptics" => Self::NoHaptics,
         "spotify-keep-playing-in-voice" => Self::SpotifyKeepPlayingInVoice,
         "spotify-keep-activity-when-idle" => Self::SpotifyKeepActivityWhenIdle,
         "unlock-stream-quality" => Self::UnlockStreamQuality,
         _ => {
            let count = name.strip_prefix(QUICK_REACTIONS).ok_or(())?;
            return count.parse().map(Self::QuickReactions).map_err(drop);
         },
      })
   }
}

/// Where a wasm plugin's decorator draws, and what an item's id names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoration {
   /// Under a message's content, by message id.
   MessageContent,
   /// After a message's timestamp, by message id.
   MessageHeader,
   /// After a name in the member and DM lists, by user id.
   MemberName,
   /// After the author's name in message headers, by user id.
   AuthorName,
   /// Before a channel's name, by channel id.
   ChannelStart,
   /// At a channel row's end, by channel id.
   ChannelEnd,
   /// A row of a server's tooltip, by server id.
   ServerTooltip,
   /// A titled section on phone profiles, by user id.
   ProfileSection,
}

/// An icon a decoration draws, filled with `color` (32-bit ARGB). Phones show
/// `uri` as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Glyph {
   /// SVG sources, one unless it animates.
   pub frames:   Vec<String>,
   pub frame_ms: u32,
   pub color:    Option<u32>,
   pub uri:      Option<String>,
}

/// One run of what a wasm decorator drew. Colors are 32-bit ARGB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
   pub text:  String,
   pub color: Option<u32>,
   pub icons: Vec<Glyph>,
}

/// What one wasm decorator drew for one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
   pub priority: i32,
   pub pieces:   Vec<Piece>,
   pub tint:     Option<u32>,
}

impl Rendered {
   /// The pieces' text as one run, for places that draw one.
   #[must_use]
   pub fn text(&self) -> String {
      self.pieces.iter().map(|piece| piece.text.as_str()).collect()
   }

   /// The first piece's color, for places that draw one run.
   #[must_use]
   pub fn color(&self) -> Option<u32> {
      self.pieces.iter().find_map(|piece| piece.color)
   }

   pub fn icons(&self) -> impl Iterator<Item = &Glyph> {
      self.pieces.iter().flat_map(|piece| &piece.icons)
   }
}

/// A wasm plugin's decorator, as platforms see it.
#[derive(Clone, Debug)]
pub struct WasmDecorator {
   pub id:         u64,
   pub plugin:     String,
   pub decoration: Decoration,
   pub priority:   i32,
   /// A profile section's heading, empty at other decorations.
   pub title:      String,
}

/// A letter or digit key, `A`-`Z` or `0`-`9`, held with Ctrl or Alt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortcutSpec {
   pub key:   u8,
   pub ctrl:  bool,
   pub shift: bool,
   pub alt:   bool,
}

/// A wasm plugin's profile tab, as platforms see it.
#[derive(Clone, Debug)]
pub struct WasmTab {
   pub id:       u64,
   pub plugin:   String,
   pub title:    String,
   pub priority: i32,
}

/// A wasm plugin's page: its title and the node tree it built.
#[derive(Clone, Debug)]
pub struct PageSpec {
   pub title: String,
   pub root:  PageNode,
}

/// One node of a page. `key` names it in [`PageEvent`]s.
#[derive(Clone, Debug)]
pub struct PageNode {
   pub key:      u32,
   pub kind:     PageKind,
   pub children: Vec<Self>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
   None,
   Xs,
   Sm,
   Md,
   Lg,
   Xl,
}

impl Space {
   /// In logical pixels, Discord's spacing scale.
   #[must_use]
   pub const fn px(self) -> f32 {
      match self {
         Self::None => 0.0,
         Self::Xs => 4.0,
         Self::Sm => 8.0,
         Self::Md => 12.0,
         Self::Lg => 16.0,
         Self::Xl => 24.0,
      }
   }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
   Start,
   Center,
   End,
   Stretch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextStyle {
   Body,
   Muted,
   Heading,
   Label,
   Code,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonStyle {
   Primary,
   Secondary,
   Ghost,
   Pill,
   Icon,
   Danger,
}

#[derive(Clone, Debug)]
pub enum PageKind {
   Row {
      gap:   Space,
      align: Align,
      wrap:  bool,
   },
   Column {
      gap:   Space,
      align: Align,
   },
   Text {
      text:  String,
      style: TextStyle,
      /// 0xRRGGBB.
      color: Option<u32>,
   },
   Button {
      label:    String,
      icon:     Option<IconSpec>,
      style:    ButtonStyle,
      active:   bool,
      disabled: bool,
   },
   Input {
      text:        String,
      placeholder: String,
      search:      bool,
      multiline:   bool,
   },
   Scroll {
      max_height: Option<u32>,
      columns:    u8,
   },
   Image {
      url:    String,
      width:  u32,
      height: u32,
   },
   Icon(IconSpec),
   Toggle {
      label: String,
      on:    bool,
   },
   Divider,
}

/// What the user did on a wasm plugin's page.
#[derive(Clone, Debug)]
pub enum PageEvent {
   Pressed(u32),
   Toggled(u32, bool),
   Typed(u32, String),
   Dismissed,
}

/// A row in a menu or a picker.
#[derive(Clone, Debug)]
pub struct ChoiceSpec {
   pub label:  String,
   pub icon:   Option<IconSpec>,
   pub danger: bool,
}

/// A wasm plugin's row in the message long-press menu.
#[derive(Clone, Debug)]
pub struct WasmAction {
   pub id:          u64,
   pub plugin:      String,
   pub row:         ChoiceSpec,
   pub priority:    i32,
   /// Shown only where [`crate::wasm_action_visible`] says so.
   pub conditional: bool,
   /// A submenu on Desktop.
   pub children:    Vec<ChoiceSpec>,
}

/// Why a theme or font change did not happen.
#[derive(Clone, Debug)]
pub enum LookError {
   NotOnThisPlatform,
   Failed(String),
}

/// A `.theme.css` or `.theme.json` file in the themes folder.
#[derive(Clone, Debug)]
pub struct ThemeInfo {
   pub file:        String,
   pub name:        String,
   pub description: Option<String>,
   pub author:      Option<String>,
}

/// Colors or fonts a wasm plugin sets, taken back by the id it set them with.
#[derive(Clone, Debug)]
pub enum Look {
   ThemeFile(String),
   ThemeCss(String),
   Fonts { main: String, mono: String },
}

/// A picker under the message box whose presses plugins take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Picker {
   Emoji,
   Sticker,
}

/// What a double tap on a message starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gesture {
   Reply,
   Edit,
}

/// Keyboard state captured before dispatching a desktop double click.
#[derive(Clone, Copy, Debug, Default)]
pub struct TapModifiers {
   pub ctrl:  bool,
   pub shift: bool,
}

/// What a phone draws in place of gg sans.
#[derive(Clone, Copy, Debug)]
pub enum Face {
   Discord,
   System,
   Imported,
}

/// A hold a platform handed out, which it takes back by the same value.
#[derive(Clone, Copy, Debug)]
pub enum Holding {
   Tweak(u64),
   Hidden(u64),
}

/// What the user has open.
#[derive(Clone, Debug, Default)]
pub struct Here {
   pub channel: Option<String>,
   pub guild:   Option<String>,
   pub me:      Option<String>,
}

/// Something the user should hear about outside the settings page.
pub enum Notice<'a> {
   /// The site has a newer loader or newer plugins.
   UpdateAvailable(&'a Update),
   /// Plugins updated in place.
   PluginsUpdated(&'a [String]),
}

pub trait Platform: Sync {
   /// Sends `request` through the platform's own HTTP stack.
   fn send(&self, request: &Request) -> Result<Response, FetchError>;

   /// Runs `sql` with `args` bound to its `?`s over the cache at `database`.
   fn query(&self, database: &Path, sql: &str, args: &[String]) -> Result<Rows, StoreError>;

   /// Sends `method path` with Phoenix's session headers and waits for the
   /// answer.
   fn discord(
      &self,
      method: &str,
      path: &str,
      headers: Vec<(String, String)>,
      body: Vec<u8>,
   ) -> Result<Response, DiscordError>;

   /// Opens Phoenix's `OAuth2` authorize flow and returns the redirect URL.
   fn authorize(&self, request: &Authorization) -> Result<String, DiscordError>;

   /// Runs libdiscord's command `request` (`{"type": name, ...args}`) and
   /// returns its JSON reply, on clients that have the command layer.
   fn command(&self, _name: &str, _request: &str) -> Result<String, DiscordError> {
      Err(DiscordError::NoCommands)
   }

   /// Keeps the platform's own JS state in `ctx`'s userdata.
   fn init(&self, ctx: &Ctx<'_>) -> rquickjs::Result<()>;

   /// Adds the platform's namespaces to a plugin's `phoenix` object, the
   /// ones `permissions` grants.
   fn api<'js>(
      &self,
      ctx: &Ctx<'js>,
      plugin: &str,
      permissions: &Permissions,
      api: &Object<'js>,
      messages: &Object<'js>,
   ) -> rquickjs::Result<()>;

   /// Adds what only the console prompt's `phoenix` object gets.
   fn console<'js>(&self, _ctx: &Ctx<'js>, _phoenix: &Object<'js>) -> rquickjs::Result<()> {
      Ok(())
   }

   /// Drops what `plugin` registered with the platform.
   fn unload(&self, ctx: &Ctx<'_>, plugin: &str);

   /// Starts the staff unlock against `image`.
   fn staff(&self, image: &'static Image<'static>);

   /// Runs first in every gateway handler call, with the store it received.
   fn gateway(&self, store: *mut c_void);

   /// A plugin hook changed the text of a message from `original` to `shown`.
   fn rewritten(&self, _original: String, _shown: String) {}

   /// Runs before the plugins load, with phoenix's home directory.
   fn before_plugins(&self, _home: &Path) {}

   /// Runs once the plugins loaded. `first_run` is true when the user had no
   /// saved choices yet.
   fn started(&self, first_run: bool, plugins: &[String]);

   /// Redraws the settings pages, after what they show changed.
   fn refresh(&self);

   /// A line was logged by the module `target`.
   fn logged(&self, _target: &str) {}

   fn toast(&self, message: &str);

   fn notify(&self, notice: Notice<'_>);

   /// Shows plugin `plugin`'s banner, closing it after a few seconds unless
   /// `sticky`.
   fn banner(&self, _plugin: &str, _title: &str, _body: Option<&str>, _sticky: bool) {}

   /// Whether the site's loader updates this install, so site plugins wait
   /// for it.
   fn updates_loader(&self) -> bool {
      false
   }

   /// How the user gets a newer loader when [`Self::updates_loader`] is false.
   fn loader_update_hint(&self) -> &'static str {
      "restart Sunbird to update"
   }

   /// Installs the site's loader `version`, with `update`'s plugins, and
   /// releases `slot` when done.
   fn update_loader(&self, _slot: Slot, _version: &str, _update: &Update) {}

   /// Answers a debug shell request the core does not know.
   fn route(&self, _request: &remote::Request) -> Option<remote::Reply> {
      None
   }

   /// The endpoints [`Self::route`] answers, for the debug shell's help.
   fn routes(&self) -> &'static str {
      ""
   }

   /// What support asks about this device and Discord first, as labeled
   /// lines for `/debug`.
   fn about(&self) -> Vec<(&'static str, String)> {
      Vec::new()
   }

   /// Adds or replaces the wasm button `id` in `slot`. A press reaches
   /// [`crate::wasm::pressed`].
   fn mount_button(
      &self,
      _plugin: &str,
      _slot: MountSlot,
      _id: u64,
      _button: &ButtonSpec,
   ) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Redraws the mounted wasm button `id` in place.
   fn update_button(&self, _id: u64, _button: &ButtonSpec) {}

   fn unmount(&self, _id: u64) {}

   /// Draws the picture at `url`, an `http(s)` URL the plugin may load, in
   /// place of server folder `folder`'s icons as picture `id`, until
   /// [`Self::unmount`] takes `id` down. The latest picture for a folder
   /// shows.
   fn set_folder_icon(&self, _id: u64, _folder: u64, _url: &str) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Takes `shortcut` from Discord as wasm shortcut `id`. A press reaches
   /// [`crate::wasm_button_pressed`].
   fn add_shortcut(&self, _id: u64, _shortcut: ShortcutSpec) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   fn remove_shortcut(&self, _id: u64) {}

   /// Whether this platform can draw wasm user panels now.
   fn user_panels(&self) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Draws wasm user panel `id` as `panel`, adding it the first time, or
   /// hides it with `None`.
   fn show_user_panel(&self, _id: u64, _panel: Option<&PanelSpec>) {}

   fn remove_user_panel(&self, _id: u64) {}

   /// Opens wasm page `id`. What the user does there reaches
   /// [`crate::wasm_page_event`].
   fn open_page(&self, _id: u64, _page: &PageSpec) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Redraws open page `id` from `page`.
   fn update_page(&self, _id: u64, _page: &PageSpec) {}

   fn close_page(&self, _id: u64) {}

   fn here(&self) -> Here {
      Here::default()
   }

   fn insert_composer(&self, _text: &str) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   fn copy(&self, _text: &str) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   fn open_url(&self, _url: &str) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Holds `tweak` for plugin `plugin`.
   fn take(&self, _plugin: &str, _tweak: Tweak) -> Result<Holding, UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Hides the views with accessibility id `id` for plugin `plugin`.
   fn hide(&self, _plugin: &str, _id: &str) -> Result<Holding, UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   fn let_go(&self, _holding: Holding) {}

   /// Turns double taps on messages on or off. On, each reaches [`crate::wasm_double_tap`].
   fn double_taps(&self, _on: bool) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Whether wasm plugins take `picker`'s presses, through
   /// [`crate::wasm_emoji_pick`] and [`crate::wasm_sticker_pick`].
   fn pickers(&self, _picker: Picker, _on: bool) {}

   fn themes(&self) -> Result<Vec<ThemeInfo>, LookError> {
      Err(LookError::NotOnThisPlatform)
   }

   /// Shows `look` until [`Self::drop_look`] with the same `id`, or a newer look of its kind.
   fn set_look(&self, _id: u64, _look: &Look) -> Result<(), LookError> {
      Err(LookError::NotOnThisPlatform)
   }

   fn drop_look(&self, _id: u64) {}

   fn open_themes_folder(&self) -> Result<(), LookError> {
      Err(LookError::NotOnThisPlatform)
   }

   fn font_families(&self) -> Result<Vec<String>, LookError> {
      Err(LookError::NotOnThisPlatform)
   }

   /// Asks for a font file and keeps it as plugin `plugin`'s. Blocks.
   fn import_font(&self, _plugin: &str) -> Result<bool, LookError> {
      Err(LookError::NotOnThisPlatform)
   }

   /// Blocks.
   fn set_face(&self, _plugin: &str, _face: Face) -> Result<(), LookError> {
      Err(LookError::NotOnThisPlatform)
   }

   fn restart(&self) -> Result<(), LookError> {
      Err(LookError::NotOnThisPlatform)
   }

   /// Shows a picker of `options`, or with `message` a dialog, and waits for
   /// the index picked, `None` when dismissed. Blocks, so call it off
   /// Discord's UI threads.
   fn choose(
      &self,
      _title: Option<&str>,
      _message: Option<&str>,
      _options: &[ChoiceSpec],
   ) -> Result<Option<u32>, UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   fn action_added(&self, _action: &WasmAction) {}

   fn action_removed(&self, _action: &WasmAction) {}

   fn decorator_added(&self, _decorator: &WasmDecorator) {}

   fn decorator_removed(&self, _decorator: &WasmDecorator) {}

   /// Adds `tab` to profiles. Opening it reaches [`crate::wasm_tab_opened`].
   fn tab_added(&self, _tab: &WasmTab) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   fn tab_removed(&self, _tab: &WasmTab) {}

   /// Draws `page` as `tab`'s page on `user`'s profile, redrawn through
   /// [`Self::update_page`] and taken down through [`Self::close_page`].
   fn show_tab(
      &self,
      _tab: &WasmTab,
      _user: u64,
      _id: u64,
      _page: &PageSpec,
   ) -> Result<(), UiRefusal> {
      Err(UiRefusal::NotOnThisPlatform)
   }

   /// Forgets what `decorator` drew for item `id`, or for every item, and
   /// asks it again.
   fn redecorate(&self, _decorator: &WasmDecorator, _id: Option<u64>) {}
}
