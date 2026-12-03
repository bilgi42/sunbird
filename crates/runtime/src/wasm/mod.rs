//! Wasm component plugins, run by wasmtime beside the `QuickJS` engine.
//!
//! - Each running plugin is a [`Session`] owning one `Store`. Blocking hooks
//!   (gateway rewrites, send interceptors) lock it and call into the guest on
//!   the caller's thread, since a hop to another thread costs up to 1.8 ms on
//!   phones against 2.4 µs for a direct call.
//! - One executor thread drives every plugin's async exports (`init`,
//!   after-hooks, button presses), holding a store only while its guest code
//!   runs.
//! - A trap leaves the guest's memory in an unknown state, so the store is
//!   dropped, which unregisters everything it held, and the plugin restarts
//!   after a backoff.
//! - Grants are the WIT interfaces the component imports.

pub mod actions;
pub mod appearance;
mod bindings;
pub mod decorations;
pub mod endpoint;
pub mod entities;
pub mod imports;
pub mod json;
pub mod pages;
pub mod picks;
pub mod regex;
pub mod session;
pub mod tabs;

use std::{
   collections::{
      BTreeMap,
      BTreeSet,
   },
   ffi::OsString,
   fmt::Write,
   panic::{
      self,
      AssertUnwindSafe,
   },
   path::{
      Path,
      PathBuf,
   },
   pin::Pin,
   sync::{
      Arc,
      Mutex,
      MutexGuard,
      OnceLock,
      PoisonError,
      Weak,
      atomic::{
         AtomicBool,
         AtomicU64,
         AtomicUsize,
         Ordering,
      },
   },
   thread,
   time::{
      Duration,
      Instant,
   },
};

use session::{
   Clock,
   Io,
   Live,
   Session,
};
use sha2::Digest;
use wasmtime::{
   Config,
   Engine,
   Store,
   component::{
      Component,
      HasSelf,
      InstancePre,
      Linker,
      ResourceTable,
      types::ComponentItem,
   },
};

use crate::{
   Chosen,
   Header,
   PluginInfo,
   PluginState,
   Setting,
   permissions::{
      Permission,
      Permissions,
   },
};

/// Ids the wasm host hands out for registries it shares with the JS engine
/// carry this bit, so callers route them without a lookup.
pub const OWNED: u64 = 1 << 63;

/// Thread CPU time instantiation may use.
const INSTANTIATE_BUDGET: Duration = Duration::from_secs(5);

/// Threads that compile plugins at once on a cold start, at most, which
/// bounds its peak memory: the 39 bundled plugins peak at 87 MB on 8.
const COMPILERS: usize = 8;

/// How old a stale compiled file must be before a start deletes it, since
/// another Sunbird on the same data may have just compiled an update this one
/// hasn't read.
const PRUNE_AFTER: Duration = Duration::from_mins(10);

/// Restarts after a trap, in order. A plugin that traps once more stays off.
const BACKOFF: [Duration; 3] = [
   Duration::from_secs(1),
   Duration::from_secs(5),
   Duration::from_secs(30),
];

#[derive(Debug, flub::Error)]
pub enum WasmError {
   #[error("{name}: not a component wasmtime can compile: {message}")]
   Compile { name: String, message: String },
   #[error("{name}: imports {import}, which no grant provides")]
   UnknownImport { name: String, import: String },
   #[error("{name}: the sunbird:manifest section is missing or not JSON")]
   Manifest { name: String },
   #[error("{name}: needs Sunbird {min} or newer")]
   TooOld { name: String, min: String },
   /// The plugin imports a function or type this host lacks. The WIT only
   /// grows, so the plugin was built for a newer Sunbird.
   #[error("{name}: needs a newer Sunbird ({detail})")]
   Outdated { name: String, detail: String },
   #[error("{name}: {message}")]
   Start { name: String, message: String },
   #[error("the wasm host is not running")]
   NotStarted,
}

/// The `sunbird:manifest` custom section `sunbird_sdk::plugin!` writes.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Manifest {
   description: Option<String>,
   version:     Option<String>,
   author:      Option<String>,
   #[serde(default)]
   enabled:     Option<bool>,
   min_sunbird: Option<String>,
}

/// One interface a plugin may import, and the grant that allows it.
const GRANTED: [(&str, Option<Permission>); 21] = [
   ("types", None),
   ("entities", None),
   ("host", None),
   ("log", None),
   ("storage", None),
   ("settings", None),
   ("ui", None),
   ("tweaks", None),
   ("appearance", None),
   ("commands", None),
   ("regex", None),
   ("json", None),
   ("gateway", Some(Permission::Gateway)),
   ("stores", Some(Permission::Gateway)),
   ("rewrite", Some(Permission::Rewrite)),
   ("discord", Some(Permission::DiscordRead)),
   ("discord-write", Some(Permission::DiscordWrite)),
   ("http", Some(Permission::Http)),
   ("messages", Some(Permission::Messages)),
   ("lifecycle", None),
   ("settings-handler", None),
];

/// What a guest's store holds: the host side of every resource it created.
pub struct Guest {
   plugin:   Arc<Shared>,
   /// The session that owns this store, which registrations hold.
   session:  Weak<Session>,
   table:    ResourceTable,
   /// What each held switch holds, by setting key.
   holds:    BTreeMap<String, imports::Held>,
   blocking: bool,
   /// Time the guest has run since its tasks last all waited on the host,
   /// for the async budget. Time queued behind other plugins doesn't count.
   burst:    Duration,
   /// The thread CPU time when the running call started, and how much of it
   /// the call may use.
   cpu_at:   Duration,
   allowed:  Duration,
   /// Why `init` refused, which the executor turns into the failed state.
   refused:  Option<String>,
}

/// A plugin's state that outlives its store across restarts.
pub struct Shared {
   name:        String,
   permissions: Arc<Permissions>,
   specs:       Mutex<Vec<bindings::sunbird::plugin::settings::Spec>>,
   chosen:      Mutex<BTreeMap<String, Chosen>>,
   storage:     PathBuf,
   io:          Mutex<Io>,
   stored:      Arc<Mutex<imports::Stored>>,
}

/// The handler interfaces a plugin exports. Only `lifecycle` is required,
/// the rest come with the grants whose worlds export them.
pub struct Exports {
   lifecycle:     handlers::lifecycle::Guest,
   settings:      Option<handlers::settings_handler::Guest>,
   ui:            Option<handlers::ui_handler::Guest>,
   gateway:       Option<handlers::gateway_handler::Guest>,
   rewrite:       Option<handlers::rewrite_handler::Guest>,
   discord:       Option<handlers::discord_handler::Guest>,
   discord_write: Option<handlers::discord_write_handler::Guest>,
   messages:      Option<handlers::messages_handler::Guest>,
}

use bindings::exports::sunbird::plugin as handlers;

impl Exports {
   fn load(
      store: &mut Store<Guest>,
      pre: &wasmtime::component::InstancePre<Guest>,
      instance: &wasmtime::component::Instance,
   ) -> wasmtime::Result<Self> {
      macro_rules! optional {
         ($interface:ident) => {
            handlers::$interface::GuestIndices::new(pre)
               .ok()
               .map(|indices| indices.load(&mut *store, instance))
               .transpose()?
         };
      }
      Ok(Self {
         lifecycle:     handlers::lifecycle::GuestIndices::new(pre)?.load(&mut *store, instance)?,
         settings:      optional!(settings_handler),
         ui:            optional!(ui_handler),
         gateway:       optional!(gateway_handler),
         rewrite:       optional!(rewrite_handler),
         discord:       optional!(discord_handler),
         discord_write: optional!(discord_write_handler),
         messages:      optional!(messages_handler),
      })
   }
}


/// Work the executor runs inside `run_concurrent`.
type Job = Box<
   dyn for<'a> FnOnce(
         &'a wasmtime::component::Accessor<Guest>,
         Arc<Exports>,
      ) -> Pin<Box<dyn Future<Output = wasmtime::Result<()>> + Send + 'a>>
      + Send,
>;

/// Where a plugin is in its life. Every start carries a token, so a restart
/// or start that a stop or another start overtook never publishes.
enum Lifecycle {
   Off,
   Starting { token: u64, traps: u32 },
   Running { session: Arc<Session>, traps: u32 },
   Backoff { token: u64, traps: u32 },
   Failed(String),
}

fn token() -> u64 {
   static NEXT: AtomicU64 = AtomicU64::new(1);
   NEXT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) struct Plugin {
   shared: Arc<Shared>,
   bytes:  Arc<[u8]>,
   header: Header,
   state:  Mutex<Lifecycle>,
}

pub struct Host {
   engine:  Engine,
   linker:  Linker<Guest>,
   plugins: Mutex<BTreeMap<String, Arc<Plugin>>>,
   /// The components the patcher bundled, which a Discord update carries over.
   bundled: Mutex<BTreeMap<String, Arc<[u8]>>>,
   clock:   Clock,
   home:    PathBuf,
   cache:   PathBuf,
   /// The files in `cache` this run's plugins compiled to.
   used:    Mutex<BTreeSet<OsString>>,
}

static HOST: OnceLock<Host> = OnceLock::new();

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
   mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[must_use]
pub fn host() -> Option<&'static Host> {
   HOST.get()
}

/// Starts the engine. Plugins load afterwards through [`Host::load`].
pub fn start(home: &Path) -> Result<&'static Host, WasmError> {
   if let Some(host) = HOST.get() {
      return Ok(host);
   }
   let host = open(home)?;
   Ok(HOST.get_or_init(|| host))
}

/// A host with no plugins, keeping its files under `home`.
fn open(home: &Path) -> Result<Host, WasmError> {
   let failed = |name: &str| {
      let name = name.to_owned();
      move |err: wasmtime::Error| {
         WasmError::Start {
            name,
            message: err.to_string(),
         }
      }
   };
   let mut config = Config::new();
   config
      .wasm_component_model_async(true)
      .concurrency_support(true)
      .epoch_interruption(true)
      .max_wasm_stack(256 << 10);
   // At 128 MiB per plugin, armv7's 4 GiB address space failed the mmap
   // after 12 plugins, so 32-bit keeps wasmtime's 10 MiB default.
   if cfg!(target_pointer_width = "64") {
      config.memory_reservation(128 << 20);
   }
   // iOS forbids writable executable pages, so it runs Pulley bytecode
   // there, without the signal handlers native code traps through.
   let pulley = if cfg!(target_pointer_width = "32") {
      Some("pulley32")
   } else if cfg!(target_os = "ios") {
      config.signals_based_traps(false);
      Some("pulley64")
   } else {
      None
   };
   if let Some(pulley) = pulley {
      config.target(pulley).map_err(failed("engine"))?;
   }
   let engine = Engine::new(&config).map_err(failed("engine"))?;
   let mut linker = Linker::new(&engine);
   bindings::Plugin::add_to_linker::<Guest, HasSelf<Guest>>(&mut linker, |guest| guest)
      .map_err(failed("linker"))?;
   let cache = home.join("cache").join("wasm").join(format!(
      "{:016x}",
      hash(&engine.precompile_compatibility_hash())
   ));
   let threads = |err: std::io::Error| {
      WasmError::Start {
         name:    "threads".to_owned(),
         message: err.to_string(),
      }
   };
   let clock = Clock::start(engine.clone()).map_err(threads)?;
   session::start_exec().map_err(threads)?;
   Ok(Host {
      engine,
      linker,
      plugins: Mutex::new(BTreeMap::new()),
      bundled: Mutex::new(BTreeMap::new()),
      clock,
      home: home.to_owned(),
      cache,
      used: Mutex::new(BTreeSet::new()),
   })
}

fn hash(value: &impl std::hash::Hash) -> u64 {
   use std::hash::{
      BuildHasher,
      BuildHasherDefault,
      DefaultHasher,
   };
   BuildHasherDefault::<DefaultHasher>::default().hash_one(value)
}

impl Host {
   /// Compiles the plugins in `found` that start as `saved` has them and whose
   /// code isn't cached yet, several at once, so [`Self::load_installed`] finds
   /// each one cached and starts them in order, as closely spaced as on a warm
   /// start.
   fn compile_missing(
      &self,
      found: &BTreeMap<String, std::io::Result<Vec<u8>>>,
      saved: &SavedChoices,
   ) {
      // Android loads plugins in the library's constructor, under the linker's
      // lock, which a compiler panic unwinding on another thread would wait on
      // forever while the constructor waits for that thread.
      if cfg!(target_os = "android") {
         return;
      }
      // Largest first, so the slowest compile never starts last.
      // The load loop turns away the ones `vet` refuses before compiling them.
      let mut plugins = found
         .iter()
         .filter_map(|(name, bytes)| {
            let bytes = bytes.as_ref().ok()?;
            saved
               .on(name, &vet(name, bytes).ok()?)
               .then_some((name, bytes))
         })
         .collect::<Vec<_>>();
      plugins.sort_by_key(|(_, bytes)| std::cmp::Reverse(bytes.len()));
      let threads = thread::available_parallelism()
         .map_or(1, std::num::NonZero::get)
         .min(COMPILERS)
         .min(plugins.len());
      if threads < 2 {
         return;
      }
      // Without a cache the load loop would compile every plugin again.
      if let Err(err) = std::fs::create_dir_all(&self.cache) {
         log::warn!(
            "wasm: no code cache at {}, compiling plugins one at a time: {err}",
            self.cache.display()
         );
         return;
      }
      let next = AtomicUsize::new(0);
      let unwritable = AtomicBool::new(false);
      // The threads hash the plugins too, which is all a warm start does here.
      let work = || {
         while let Some((name, bytes)) = plugins.get(next.fetch_add(1, Ordering::Relaxed)) {
            if unwritable.load(Ordering::Relaxed) {
               continue;
            }
            let cached = self.cache_path(bytes);
            if !cached.exists() {
               // The load loop compiles a plugin that fails or panics here
               // again, and reports it there after the plugins before it
               // have started.
               let built =
                  panic::catch_unwind(AssertUnwindSafe(|| self.build(name, bytes, &cached)));
               // A cache that takes no file would have the loop compile
               // every plugin a second time.
               if matches!(built, Ok(Ok(_))) && !cached.exists() {
                  unwritable.store(true, Ordering::Relaxed);
               }
            }
         }
      };
      thread::scope(|scope| {
         for _ in 0..threads {
            // A thread the OS refuses leaves its share to the others, or to
            // the load loop.
            if let Err(err) = thread::Builder::new()
               .name("sunbird-wasm-compile".to_owned())
               .spawn_scoped(scope, work)
            {
               log::warn!("wasm: could not start a compile thread: {err}");
            }
         }
      });
   }

   /// Compiles `bytes`, or loads the cached code for them.
   fn compile(&self, name: &str, bytes: &[u8]) -> Result<Component, WasmError> {
      let cached = self.cache_path(bytes);
      self
         .cached(name, &cached)
         .map_or_else(|| self.build(name, bytes, &cached), Ok)
   }

   /// Where the code compiled from `bytes` is cached.
   fn cache_path(&self, bytes: &[u8]) -> PathBuf {
      let file = cache_file(bytes);
      lock(&self.used).insert(file.clone().into());
      self.cache.join(file)
   }

   /// The code cached at `cached`. One that exists and won't load is logged,
   /// since every launch then compiles it again.
   fn cached(&self, name: &str, cached: &Path) -> Option<Component> {
      // SAFETY: the cache directory is keyed by this engine's compatibility
      // hash and only this process writes `.cwasm` files into it.
      match unsafe { Component::deserialize_file(&self.engine, cached) } {
         Ok(component) => Some(component),
         Err(err) => {
            if cached.exists() {
               log::warn!("wasm: cached code for {name} did not load, compiling again: {err:#}");
            }
            None
         },
      }
   }

   /// Compiles `bytes` and caches the code at `cached`.
   fn build(&self, name: &str, bytes: &[u8], cached: &Path) -> Result<Component, WasmError> {
      let started = Instant::now();
      let component = Component::new(&self.engine, bytes).map_err(|err| {
         WasmError::Compile {
            name:    name.to_owned(),
            message: format!("{err:#}"),
         }
      })?;
      log::info!("wasm: compiled {name} in {:?}", started.elapsed());
      if let Ok(code) = component.serialize()
         && std::fs::create_dir_all(&self.cache).is_ok()
         && let Err(err) = crate::atomic_file::replace(cached, &code)
      {
         log::warn!("wasm: could not cache {name}: {err}");
      }
      Ok(component)
   }

   /// The grants `component` asks for by importing their interfaces.
   fn grants(&self, name: &str, component: &Component) -> Result<BTreeSet<Permission>, WasmError> {
      let mut grants = BTreeSet::new();
      for (import, item) in component.component_type().imports(&self.engine) {
         if !matches!(item.ty, ComponentItem::ComponentInstance(_)) {
            continue;
         }
         let interface = import
            .strip_prefix("sunbird:plugin/")
            .and_then(|rest| rest.split('@').next());
         let Some((_, grant)) =
            interface.and_then(|interface| GRANTED.iter().find(|(known, _)| *known == interface))
         else {
            return Err(WasmError::UnknownImport {
               name:   name.to_owned(),
               import: import.to_owned(),
            });
         };
         grants.extend(*grant);
      }
      Ok(grants)
   }

   /// Why this host can't run `bytes` as plugin `name`, if it can't.
   pub fn check(&self, name: &str, bytes: &[u8]) -> Result<(), WasmError> {
      vet(name, bytes)?;
      self.prepare(name, bytes).map(drop)
   }

   /// The code of plugin `name` linked against this host, and the grants its
   /// imports ask for.
   fn prepare(
      &self,
      name: &str,
      bytes: &[u8],
   ) -> Result<(InstancePre<Guest>, BTreeSet<Permission>), WasmError> {
      let component = self.compile(name, bytes)?;
      let grants = self.grants(name, &component)?;
      let pre = self.linker.instantiate_pre(&component).map_err(|err| {
         WasmError::Outdated {
            name:   name.to_owned(),
            detail: err.to_string(),
         }
      })?;
      if let Err(err) = handlers::lifecycle::GuestIndices::new(&pre) {
         return Err(WasmError::Start {
            name:    name.to_owned(),
            message: format!("{err:#}"),
         });
      }
      Ok((pre, grants))
   }

   /// Loads or replaces the plugin `name` from `bytes`, starting it when the
   /// user has it on.
   pub fn load(
      &'static self,
      name: &str,
      bytes: Vec<u8>,
      choices: Choices,
   ) -> Result<(), WasmError> {
      let manifest = vet(name, &bytes)?;
      let header = Header {
         description: manifest.description,
         version:     manifest.version,
         author:      manifest.author,
         default_off: manifest.enabled == Some(false),
         min_sunbird: manifest.min_sunbird,
      };
      let Choices { enabled, chosen } = choices;
      let on = enabled.unwrap_or(!header.default_off);
      // A plugin left off compiles once it is turned on, so a cold start
      // doesn't compile it for nothing.
      let (pre, grants) = if on {
         let (pre, grants) = self.prepare(name, &bytes)?;
         (Some(pre), grants)
      } else {
         // So the prune keeps the code it compiled to when last on.
         lock(&self.used).insert(cache_file(&bytes).into());
         (None, declared(name, &bytes)?)
      };
      let old = lock(&self.plugins).remove(name);
      if let Some(old) = old {
         old.stop(Lifecycle::Off);
      }
      let token = token();
      let storage = crate::storage_path(&self.home, name);
      let plugin = Arc::new(Plugin {
         shared: Arc::new(Shared {
            name:        name.to_owned(),
            permissions: Arc::new(Permissions::Declared(grants)),
            specs:       Mutex::new(Vec::new()),
            chosen:      Mutex::new(chosen),
            stored:      imports::stored(&storage),
            storage,
            io:          Mutex::default(),
         }),
         bytes: bytes.into(),
         header,
         state: Mutex::new(if on {
            Lifecycle::Starting { token, traps: 0 }
         } else {
            Lifecycle::Off
         }),
      });
      lock(&self.plugins).insert(name.to_owned(), Arc::clone(&plugin));
      if let Some(pre) = pre {
         self.boot(&plugin, &pre, token);
      }
      Ok(())
   }

   /// Starts a session for `plugin` if it is still starting under `token`.
   fn boot(&'static self, plugin: &Arc<Plugin>, pre: &InstancePre<Guest>, token: u64) {
      let session = Arc::new(Session::new(
         Arc::clone(&plugin.shared),
         Arc::downgrade(plugin),
      ));
      let guest = Guest {
         plugin:   Arc::clone(&plugin.shared),
         session:  Arc::downgrade(&session),
         table:    ResourceTable::new(),
         holds:    BTreeMap::new(),
         blocking: false,
         burst:    Duration::ZERO,
         cpu_at:   Duration::ZERO,
         allowed:  Duration::ZERO,
         refused:  None,
      };
      let mut store = session::store(&self.engine, guest);
      session::arm(&mut store, INSTANTIATE_BUDGET);
      self.clock.enter();
      let instance = futures::executor::block_on(pre.instantiate_async(&mut store))
         .and_then(|instance| Exports::load(&mut store, pre, &instance));
      self.clock.leave();
      let instance = match instance {
         Ok(instance) => Arc::new(instance),
         Err(err) => {
            plugin.fail_start(token, format!("{err:#}"));
            return;
         },
      };
      {
         let mut state = lock(&plugin.state);
         let Lifecycle::Starting { token: now, traps } = *state else {
            return;
         };
         if now != token {
            return;
         }
         session.start(Live { store, instance });
         *state = Lifecycle::Running {
            session: Arc::clone(&session),
            traps,
         };
      }
      session.run(Box::new(move |accessor, instance| {
         Box::pin(async move {
            let started = instance.lifecycle.call_init(accessor).await?;
            if let Err(message) = started {
               accessor.with(|mut access| access.get().refused = Some(message));
            }
            Ok(())
         })
      }));
   }

   /// Compiles plugin `plugin` and boots it under `token`.
   fn restart(&'static self, plugin: &Arc<Plugin>, token: u64) {
      let name = &plugin.shared.name;
      let prepared = self.prepare(name, &plugin.bytes).and_then(|(pre, grants)| {
         // A plugin loaded while off got the grants its import names read as,
         // which must be what the code links against.
         match &*plugin.shared.permissions {
            Permissions::Declared(declared) if *declared == grants => Ok(pre),
            _ => {
               Err(WasmError::Start {
                  name:    name.clone(),
                  message: "its imports ask for other grants than it loaded with".to_owned(),
               })
            },
         }
      });
      match prepared {
         Ok(pre) => self.boot(plugin, &pre, token),
         Err(err) => plugin.fail_start(token, err.to_string()),
      }
   }

   fn plugin(&self, name: &str) -> Option<Arc<Plugin>> {
      lock(&self.plugins).get(name).cloned()
   }

   /// The component the patcher bundled as plugin `name`.
   #[must_use]
   pub fn bundled(&self, name: &str) -> Option<Arc<[u8]>> {
      lock(&self.bundled).get(name).cloned()
   }

   /// The component plugin `name` runs.
   #[must_use]
   pub fn code(&self, name: &str) -> Option<Arc<[u8]>> {
      self.plugin(name).map(|plugin| Arc::clone(&plugin.bytes))
   }

   /// What plugin `name`'s imports grant it.
   #[must_use]
   pub fn permissions(&self, name: &str) -> Option<Arc<Permissions>> {
      self
         .plugin(name)
         .map(|plugin| Arc::clone(&plugin.shared.permissions))
   }

   #[must_use]
   pub fn owns(&self, name: &str) -> bool {
      lock(&self.plugins).contains_key(name)
   }

   #[must_use]
   pub fn plugins(&self) -> Vec<PluginInfo> {
      lock(&self.plugins)
         .values()
         .map(|plugin| plugin.info())
         .collect()
   }

   pub fn set_enabled(&'static self, name: &str, enabled: bool) {
      let Some(plugin) = self.plugin(name) else {
         return;
      };
      if !enabled {
         plugin.stop(Lifecycle::Off);
         return;
      }
      let token = token();
      {
         let mut state = lock(&plugin.state);
         if !matches!(*state, Lifecycle::Off | Lifecycle::Failed(_)) {
            return;
         }
         *state = Lifecycle::Starting { token, traps: 0 };
      }
      self.restart(&plugin, token);
   }

   /// Loads `bundled` and every `*.wasm` file in `dir`, a file replacing the
   /// bundled plugin of its name, as the user left them in `choices_path`, and
   /// returns the names that started.
   pub fn load_installed(
      &'static self,
      dir: &Path,
      choices_path: &Path,
      bundled: BTreeMap<String, Vec<u8>>,
   ) -> Vec<String> {
      lock(&self.bundled).extend(
         bundled
            .iter()
            .map(|(name, bytes)| (name.clone(), Arc::<[u8]>::from(bytes.as_slice()))),
      );
      let mut found = bundled
         .into_iter()
         .map(|(name, bytes)| (name, Ok(bytes)))
         .collect::<BTreeMap<_, _>>();
      let listed = std::fs::read_dir(dir);
      // Without every plugin's code read, pruning could delete code in use.
      let mut whole = listed
         .as_ref()
         .err()
         .is_none_or(|err| err.kind() == std::io::ErrorKind::NotFound);
      for path in listed
         .into_iter()
         .flatten()
         .map(|entry| entry.map(|entry| entry.path()))
      {
         let Ok(path) = path else {
            whole = false;
            continue;
         };
         let Some(name) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|_| path.extension().is_some_and(|ext| ext == "wasm"))
         else {
            continue;
         };
         found.insert(name.to_owned(), std::fs::read(&path));
      }
      whole &= found.values().all(Result::is_ok);
      let mut saved = SavedChoices::read(choices_path);
      whole &= saved.is_ok();
      // No plugin starts without its choices, so none is compiled for nothing.
      if let Ok(saved) = &saved {
         self.compile_missing(&found, saved);
      }
      let mut names = Vec::new();
      for (name, bytes) in found {
         let loaded = bytes
            .map_err(|err| {
               WasmError::Start {
                  name:    name.clone(),
                  message: err.to_string(),
               }
            })
            .and_then(|bytes| {
               let choices = saved
                  .as_mut()
                  .map(|saved| saved.take(&name))
                  .map_err(|message| {
                     WasmError::Start {
                        name:    name.clone(),
                        message: message.clone(),
                     }
                  })?;
               self.load(&name, bytes, choices)
            });
         match loaded {
            Ok(()) => names.push(name),
            Err(err) => log::error!("{err}, loading the other plugins"),
         }
      }
      if whole {
         let used = lock(&self.used).clone();
         prune(&self.cache, &used);
      }
      names
   }

   /// Starts `name` again from its file, with its settings kept.
   pub fn reload(&'static self, name: &str) {
      let Some(plugin) = self.plugin(name) else {
         return;
      };
      let token = token();
      let old = {
         let mut state = lock(&plugin.state);
         if matches!(*state, Lifecycle::Off) {
            return;
         }
         std::mem::replace(&mut *state, Lifecycle::Starting { token, traps: 0 })
      };
      if let Lifecycle::Running { session, .. } = old {
         session.close();
      }
      self.restart(&plugin, token);
   }

   /// Each wasm plugin the user turned on or off against its default.
   #[must_use]
   pub fn toggled(&self) -> (Vec<String>, Vec<String>) {
      let (mut enabled, mut disabled) = (Vec::new(), Vec::new());
      for (name, plugin) in lock(&self.plugins).iter() {
         match (plugin.header.default_off, plugin.enabled()) {
            (true, true) => enabled.push(name.clone()),
            (false, false) => disabled.push(name.clone()),
            _ => {},
         }
      }
      (enabled, disabled)
   }

   pub fn unload(&self, name: &str) {
      let plugin = lock(&self.plugins).remove(name);
      if let Some(plugin) = plugin {
         plugin.stop(Lifecycle::Off);
      }
   }

   pub fn set_setting(&self, name: &str, key: &str, value: Chosen) {
      let Some(plugin) = self.plugin(name) else {
         return;
      };
      lock(&plugin.shared.chosen).insert(key.to_owned(), value.clone());
      let key = key.to_owned();
      let Some(session) = plugin.session() else {
         return;
      };
      session.run(Box::new(move |accessor, instance| {
         Box::pin(async move {
            accessor.with(|mut access| access.get().sync_holds());
            match instance.settings.as_ref() {
               Some(handler) => {
                  handler
                     .call_on_change(accessor, key, imports::value_of(&value))
                     .await
               },
               None => Ok(()),
            }
         })
      }));
   }

   pub fn press(&self, name: &str, key: &str) {
      let Some(plugin) = self.plugin(name) else {
         return;
      };
      let key = key.to_owned();
      let Some(session) = plugin.session() else {
         return;
      };
      session.run(Box::new(move |accessor, instance| {
         Box::pin(async move {
            match instance.settings.as_ref() {
               Some(handler) => handler.call_on_press(accessor, key).await,
               None => Ok(()),
            }
         })
      }));
   }

   /// Each running plugin's settings choices, for `plugins.json`.
   #[must_use]
   pub fn chosen(&self) -> BTreeMap<String, BTreeMap<String, Chosen>> {
      lock(&self.plugins)
         .iter()
         .map(|(name, plugin)| (name.clone(), lock(&plugin.shared.chosen).clone()))
         .filter(|(_, chosen)| !chosen.is_empty())
         .collect()
   }
}

impl Plugin {
   fn session(&self) -> Option<Arc<Session>> {
      match &*lock(&self.state) {
         Lifecycle::Running { session, .. } => Some(Arc::clone(session)),
         _ => None,
      }
   }

   fn enabled(&self) -> bool {
      !matches!(*lock(&self.state), Lifecycle::Off)
   }

   /// Moves to `next`, dropping the running store.
   fn stop(&self, next: Lifecycle) {
      let old = std::mem::replace(&mut *lock(&self.state), next);
      if let Lifecycle::Running { session, .. } = old {
         session.close();
      }
   }

   /// Marks a start under `token` failed, unless something overtook it.
   fn fail_start(&self, token: u64, message: String) {
      let mut state = lock(&self.state);
      if matches!(*state, Lifecycle::Starting { token: now, .. } if now == token) {
         log::error!("[{}] {message}", self.shared.name);
         *state = Lifecycle::Failed(message);
      }
   }

   /// Marks the plugin failed if `session` still runs it.
   fn failed_by(&self, session: &Arc<Session>, message: String) {
      let mut state = lock(&self.state);
      if !matches!(&*state, Lifecycle::Running { session: now, .. } if Arc::ptr_eq(now, session)) {
         return;
      }
      log::error!("[{}] {message}", self.shared.name);
      let old = std::mem::replace(&mut *state, Lifecycle::Failed(message));
      drop(state);
      if let Lifecycle::Running { session, .. } = old {
         session.close();
      }
   }

   /// Restarts after a backoff when `session`, which trapped, still runs the
   /// plugin, and turns it off after the last one.
   fn trapped_in(self: &Arc<Self>, session: &Arc<Session>, err: &wasmtime::Error) {
      let name = &self.shared.name;
      let mut state = lock(&self.state);
      let Lifecycle::Running { session: now, traps } = &*state else {
         return;
      };
      if !Arc::ptr_eq(now, session) {
         return;
      }
      let traps = traps + 1;
      let Some(wait) = BACKOFF.get(traps as usize - 1).copied() else {
         log::error!("[{name}] turned off after trapping {traps} times: {err:#}");
         let old = std::mem::replace(
            &mut *state,
            Lifecycle::Failed(format!("trapped {traps} times, last: {err:#}")),
         );
         drop(state);
         if let Lifecycle::Running { session, .. } = old {
            session.close();
         }
         return;
      };
      log::error!("[{name}] trapped, restarting in {wait:?}: {err:#}");
      let token = token();
      let old = std::mem::replace(&mut *state, Lifecycle::Backoff { token, traps });
      drop(state);
      if let Lifecycle::Running { session, .. } = old {
         session.close();
      }
      let (Some(exec), Some(host)) = (session::exec(), host()) else {
         return;
      };
      let plugin = Arc::downgrade(self);
      exec.after(
         wait,
         Box::new(move || {
            let Some(plugin) = plugin.upgrade() else {
               return;
            };
            {
               let mut state = lock(&plugin.state);
               let Lifecycle::Backoff { token: now, traps } = *state else {
                  return;
               };
               if now != token {
                  return;
               }
               *state = Lifecycle::Starting { token, traps };
            }
            // Compiling can take a second, which the executor can't spend.
            let starting = Arc::clone(&plugin);
            if let Err(err) = std::thread::Builder::new()
               .name("sunbird-wasm-restart".to_owned())
               .spawn(move || host.restart(&starting, token))
            {
               plugin.fail_start(token, format!("no restart thread: {err}"));
            }
         }),
      );
   }

   fn info(&self) -> PluginInfo {
      let specs = lock(&self.shared.specs).clone();
      let chosen = lock(&self.shared.chosen).clone();
      let state = match &*lock(&self.state) {
         Lifecycle::Off => PluginState::Off,
         Lifecycle::Failed(error) => PluginState::Failed(error.clone()),
         _ => PluginState::On,
      };
      PluginInfo {
         name: self.shared.name.clone(),
         state,
         installed: true,
         header: self.header.clone(),
         settings: specs
            .iter()
            .map(|spec| imports::setting_of(spec, chosen.get(&spec.key)))
            .collect::<Vec<Setting>>(),
         permissions: self.shared.permissions.declared(),
      }
   }
}

/// How the user left a plugin in `plugins.json`.
#[derive(Default)]
pub struct Choices {
   /// `None` when the user never toggled it, so its default applies.
   enabled: Option<bool>,
   chosen:  BTreeMap<String, Chosen>,
}

#[derive(Default, serde::Deserialize)]
struct SavedChoices {
   #[serde(default)]
   disabled: BTreeSet<String>,
   #[serde(default)]
   enabled:  BTreeSet<String>,
   #[serde(default)]
   settings: BTreeMap<String, BTreeMap<String, Chosen>>,
}

impl SavedChoices {
   /// The choices file the JS engine keeps. A file that exists but can't be
   /// read is an error, and one that doesn't parse gets the defaults, as in
   /// the JS engine.
   fn read(path: &Path) -> Result<Self, String> {
      match std::fs::read(path) {
         Ok(bytes) => {
            Ok(serde_json::from_slice(&bytes).unwrap_or_else(|err| {
               log::warn!(
                  "wasm: {} does not parse, plugins get their defaults: {err}",
                  path.display()
               );
               Self::default()
            }))
         },
         Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
         Err(err) => Err(format!("{}: {err}", path.display())),
      }
   }

   /// Whether the user turned plugin `name` on or off.
   fn toggled(&self, name: &str) -> Option<bool> {
      if self.disabled.contains(name) {
         Some(false)
      } else if self.enabled.contains(name) {
         Some(true)
      } else {
         None
      }
   }

   /// Whether plugin `name` starts, by the user's choice or else its default.
   fn on(&self, name: &str, manifest: &Manifest) -> bool {
      self
         .toggled(name)
         .unwrap_or_else(|| manifest.enabled != Some(false))
   }

   /// Takes plugin `name`'s entry.
   fn take(&mut self, name: &str) -> Choices {
      Choices {
         enabled: self.toggled(name),
         chosen:  self.settings.remove(name).unwrap_or_default(),
      }
   }
}

/// Plugin `name`'s entry in the choices file the JS engine keeps.
pub fn choices(path: &Path, name: &str) -> Result<Choices, WasmError> {
   SavedChoices::read(path)
      .map(|mut saved| saved.take(name))
      .map_err(|message| {
         WasmError::Start {
            name: name.to_owned(),
            message,
         }
      })
}

/// What a component would be granted as plugin `name`.
///
/// Reads its import names without compiling it. Updates staged for a newer
/// loader may import interfaces this one lacks, which only that loader can
/// judge.
pub fn grants_of(name: &str, bytes: &[u8]) -> Result<Permissions, WasmError> {
   declared(name, bytes).map(Permissions::Declared)
}

/// The grants a component's import names ask for, skipping names this host
/// doesn't know. Only the outer component's instance imports count, the same
/// ones the host links, since a nested component's imports may be satisfied
/// inside the plugin.
fn declared(name: &str, bytes: &[u8]) -> Result<BTreeSet<Permission>, WasmError> {
   let broken = |err: wasmparser::BinaryReaderError| {
      WasmError::Compile {
         name:    name.to_owned(),
         message: err.to_string(),
      }
   };
   let mut grants = BTreeSet::new();
   let mut depth = 0_usize;
   for payload in wasmparser::Parser::new(0).parse_all(bytes) {
      let imports = match payload.map_err(broken)? {
         wasmparser::Payload::ModuleSection { .. }
         | wasmparser::Payload::ComponentSection { .. } => {
            depth += 1;
            continue;
         },
         wasmparser::Payload::End(_) => {
            depth = depth.saturating_sub(1);
            continue;
         },
         wasmparser::Payload::ComponentImportSection(imports) if depth == 0 => imports,
         _ => continue,
      };
      for import in imports {
         let import = import.map_err(broken)?;
         if !matches!(import.ty, wasmparser::ComponentTypeRef::Instance(_)) {
            continue;
         }
         let interface = import
            .name
            .name
            .strip_prefix("sunbird:plugin/")
            .and_then(|rest| rest.split('@').next());
         if let Some((_, grant)) =
            interface.and_then(|interface| GRANTED.iter().find(|(known, _)| *known == interface))
         {
            grants.extend(*grant);
         }
      }
   }
   Ok(grants)
}

/// The name of the file the code compiled from `bytes` is cached in.
fn cache_file(bytes: &[u8]) -> String {
   let mut file = sha2::Sha256::digest(bytes)
      .iter()
      .fold(String::new(), |mut file, byte| {
         let _ = write!(file, "{byte:02x}");
         file
      });
   file.push_str(".cwasm");
   file
}

/// Deletes the compiled code beside and in `cache` that isn't in `keep`: the
/// files older copies of plugins compiled to, and the directories of older
/// engines. Anything else, or anything compiled within [`PRUNE_AFTER`],
/// stays, and errors (a file another process maps on Windows) are skipped.
fn prune(cache: &Path, keep: &BTreeSet<OsString>) {
   let (Some(root), Some(current)) = (cache.parent(), cache.file_name()) else {
      return;
   };
   let none = BTreeSet::new();
   for entry in std::fs::read_dir(root)
      .into_iter()
      .flatten()
      .filter_map(Result::ok)
   {
      let name = entry.file_name();
      // `file_type` doesn't follow links, so a link out of the cache stays.
      if !entry.file_type().is_ok_and(|kind| kind.is_dir()) || !is_hex(&name, 16, "") {
         continue;
      }
      let dir = entry.path();
      if name == current {
         prune_files(&dir, keep);
      } else {
         prune_files(&dir, &none);
         // Fails while the directory holds anything else.
         let _ = std::fs::remove_dir(&dir);
      }
   }
}

fn prune_files(dir: &Path, keep: &BTreeSet<OsString>) {
   for entry in std::fs::read_dir(dir)
      .into_iter()
      .flatten()
      .filter_map(Result::ok)
   {
      let name = entry.file_name();
      if keep.contains(&name) || !is_hex(&name, 64, ".cwasm") {
         continue;
      }
      let stale = entry.metadata().is_ok_and(|meta| {
         meta.is_file()
            && meta
               .modified()
               .ok()
               .and_then(|modified| modified.elapsed().ok())
               .is_some_and(|age| age >= PRUNE_AFTER)
      });
      if stale {
         let _ = std::fs::remove_file(entry.path());
      }
   }
}

/// Whether `name` is `digits` lowercase hex digits followed by `suffix`.
fn is_hex(name: &std::ffi::OsStr, digits: usize, suffix: &str) -> bool {
   name.to_str().is_some_and(|name| {
      name.strip_suffix(suffix).is_some_and(|hex| {
         hex.len() == digits
            && hex
               .bytes()
               .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
      })
   })
}

/// The version a component's manifest names.
#[must_use]
pub fn version_of(bytes: &[u8]) -> Option<String> {
   manifest(bytes)?.version
}

/// The manifest of `bytes`, or why this Sunbird can't run them as plugin
/// `name`.
fn vet(name: &str, bytes: &[u8]) -> Result<Manifest, WasmError> {
   let manifest = manifest(bytes).ok_or_else(|| {
      WasmError::Manifest {
         name: name.to_owned(),
      }
   })?;
   if let Some(min) = &manifest.min_sunbird
      && crate::update::outdated(min)
   {
      return Err(WasmError::TooOld {
         name: name.to_owned(),
         min:  min.clone(),
      });
   }
   Ok(manifest)
}

/// Reads the `sunbird:manifest` custom section, which the core module carries
/// inside the component.
fn manifest(bytes: &[u8]) -> Option<Manifest> {
   wasmparser::Parser::new(0)
      .parse_all(bytes)
      .find_map(|payload| {
         match payload.ok()? {
            wasmparser::Payload::CustomSection(section) if section.name() == "sunbird:manifest" => {
               Some(section.data())
            },
            _ => None,
         }
      })
      .and_then(|data| serde_json::from_slice(data).ok())
}

#[cfg(test)]
mod tests {
   use std::{
      collections::BTreeMap,
      fs,
      path::Path,
      time::{
         Duration,
         SystemTime,
      },
   };

   use super::{
      Choices,
      Host,
      cache_file,
      open,
   };
   use crate::PluginState;

   /// A core module holding only a manifest, which reads as a plugin but
   /// doesn't compile as a component.
   fn uncompilable(manifest: &str) -> Vec<u8> {
      let name = b"sunbird:manifest";
      let mut section = vec![u8::try_from(name.len()).unwrap()];
      section.extend_from_slice(name);
      section.extend_from_slice(manifest.as_bytes());
      let mut bytes = b"\0asm\x01\0\0\0\0".to_vec();
      bytes.push(u8::try_from(section.len()).unwrap());
      bytes.extend(section);
      bytes
   }

   fn state(host: &Host, name: &str) -> PluginState {
      host
         .plugins()
         .into_iter()
         .find(|plugin| plugin.name == name)
         .unwrap()
         .state
   }

   #[test]
   fn a_plugin_left_off_compiles_once_turned_on() {
      let home = std::env::temp_dir().join(format!("sunbird-wasm-{}", std::process::id()));
      let host: &'static Host = Box::leak(Box::new(open(&home).unwrap()));
      let bytes = uncompilable(r#"{"enabled":false}"#);
      host.load("off", bytes.clone(), Choices::default()).unwrap();
      assert!(matches!(state(host, "off"), PluginState::Off));
      host.set_enabled("off", true);
      assert!(
         matches!(state(host, "off"), PluginState::Failed(error) if error.contains("not a component"))
      );
      let on = Choices {
         enabled: Some(true),
         ..Choices::default()
      };
      assert!(host.load("on", bytes, on).is_err());
   }

   fn write(path: &Path, age: Duration) {
      fs::create_dir_all(path.parent().unwrap()).unwrap();
      fs::write(path, b"code").unwrap();
      let file = fs::File::options().write(true).open(path).unwrap();
      file.set_modified(SystemTime::now() - age).unwrap();
   }

   #[test]
   fn a_start_prunes_code_no_installed_plugin_compiles_to() {
      let home = std::env::temp_dir().join(format!("sunbird-prune-{}", std::process::id()));
      let _ = fs::remove_dir_all(&home);
      let host: &'static Host = Box::leak(Box::new(open(&home).unwrap()));
      let plugins = home.join("plugins");
      let choices = home.join("plugins.json");
      let off = uncompilable(r#"{"enabled":false}"#);
      fs::create_dir_all(&plugins).unwrap();
      fs::write(plugins.join("off.wasm"), &off).unwrap();
      let cache = &host.cache;
      let root = cache.parent().unwrap();
      let outside = home.join("outside");
      let old = Duration::from_hours(24);
      let code =
         |dir: &Path, digit: char| dir.join(format!("{}.cwasm", digit.to_string().repeat(64)));
      let kept = cache.join(cache_file(&off));
      let removed = code(cache, 'b');
      let fresh = code(cache, 'c');
      let foreign = cache.join("notes.cwasm");
      let older = root.join("fedcba9876543210");
      let held = root.join("1111111111111111");
      let linked = code(&outside, 'd');
      for (path, age) in [
         (&kept, old),
         (&removed, old),
         (&fresh, Duration::from_mins(1)),
         (&foreign, old),
         (&code(&older, 'a'), old),
         (&code(&held, 'a'), old),
         (&held.join("notes"), old),
         (&linked, old),
      ] {
         write(path, age);
      }
      #[cfg(unix)]
      {
         std::os::unix::fs::symlink(&outside, root.join("2222222222222222")).unwrap();
         std::os::unix::fs::symlink(&linked, code(cache, 'e')).unwrap();
      }
      // A plugin that didn't read may have compiled to any of them.
      fs::create_dir(plugins.join("unread.wasm")).unwrap();
      host.load_installed(&plugins, &choices, BTreeMap::new());
      assert!(removed.exists());
      fs::remove_dir(plugins.join("unread.wasm")).unwrap();
      host.load_installed(&plugins, &choices, BTreeMap::new());
      assert!(matches!(state(host, "off"), PluginState::Off));
      assert!(kept.exists() && fresh.exists() && foreign.exists());
      assert!(!removed.exists() && !older.exists());
      assert!(!code(&held, 'a').exists() && held.join("notes").exists());
      assert!(linked.exists());
      #[cfg(unix)]
      assert!(code(cache, 'e').symlink_metadata().is_ok());
      let _ = fs::remove_dir_all(&home);
   }
}
