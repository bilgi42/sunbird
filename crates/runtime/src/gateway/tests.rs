//! Drives the gateway detour and the response hooks the way the platforms
//! do, with JS and wasm plugins loaded through [`crate::start_hooked`], and
//! checks what the plugins see and what Phoenix or the client receives.

mod probe;

use std::{
   path::Path,
   sync::{
      LazyLock,
      MutexGuard,
   },
   time::{
      Duration,
      Instant,
   },
};

use log::{
   LevelFilter,
   Log,
   Metadata,
   Record,
};
use phoenix_sigs::registry::GatewayEntry;
use probe::{
   Act::{
      self,
      Content,
      Keep,
      Replace,
      Trap,
   },
   Hook,
   Paths,
};
use rquickjs::{
   Ctx,
   Object,
};

use super::*;
use crate::{
   Code,
   Plugin,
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
   platform::{
      Notice,
      Platform,
   },
   store::{
      Rows,
      StoreError,
   },
};

const OK: usize = 0x5EED;

const EVENTS: [&str; 10] = [
   "MESSAGE_CREATE",
   "READY",
   "GUILD_CREATE",
   "JS_ONLY",
   "LINKS",
   "REFUSED",
   "GRANTED",
   "TRAPPED",
   "DROPPED",
   "UNLISTENED",
];

const JS: &str = r"// @permissions gateway
const g = phoenix.gateway;
const say = (label, d) => phoenix.log.info(label, JSON.stringify(d));
phoenix.hook(g.messageCreate, {
   before(d) { say('js-before', d); d.content += ' +js'; return d; },
   after(d) { say('js-after', d); },
});
phoenix.hook(g.jsOnly, {
   before(d) { say('js-only', d); if (d.edit) { d.content = 'edited by js'; } return d; },
   after(d) { say('js-only-after', d); },
});
phoenix.hook(g.ready, {
   before(d) { say('js-ready-before', d); },
   after(d) { say('js-ready-after', d); },
});
";

const EVIL: &str = "see https://evil.example/x";

const EVIL_AGAIN: &str = "see https://evil.example/x again";

const EVIL_BODY: &str = r#"{"content":"see https://evil.example/x"}"#;

const PROBE_A: &[Hook] = &[
   ("MESSAGE_CREATE", "o0", None),
   ("MESSAGE_CREATE", "a1", Some(Content("a1 edit"))),
   ("MESSAGE_CREATE", "a2", Some(Keep)),
   ("MESSAGE_CREATE", "o1", None),
   ("READY", "r0", Some(Keep)),
   ("READY", "r1", None),
   ("GUILD_CREATE", "g1", None),
   ("LINKS", "l1", Some(Content("plain edit"))),
   ("LINKS", "l2", Some(Content(EVIL))),
   ("LINKS", "l3", Some(Content("after"))),
   ("LINKS", "l-seen", None),
   ("REFUSED", "x1", Some(Content(EVIL))),
   ("GRANTED", "g2", Some(Content(EVIL_AGAIN))),
   ("TRAPPED", "t0", Some(Content("kept"))),
   ("DROPPED", "d1", Some(Act::Drop)),
   ("REPLACE", "p1", Some(Replace(r#"{"content":"replaced"}"#))),
   ("REPLACE", "p2", Some(Replace(EVIL_BODY))),
   ("REPLACE", "p3", Some(Keep)),
];

const PROBE_B: &[Hook] = &[
   ("LINKS", "b1", Some(Keep)),
   ("REFUSED", "x2", Some(Content(EVIL))),
];

const HTTP: &[Hook] = &[("GRANTED", "h1", Some(Content(EVIL)))];

const TRAP: &[Hook] = &[("TRAPPED", "t1", Some(Trap("trapped")))];

const LAST: &[Hook] = &[("TRAPPED", "z1", Some(Keep))];

/// The probe plugins, whose hooks run by plugin name, and whether each holds
/// the `http` grant. Each trap restarts its plugin after a backoff, so each
/// path traps in a plugin of its own.
const PROBES: [(&str, Paths, bool, &[Hook]); 6] = [
   ("probe-0-http", Paths::Both, true, HTTP),
   ("probe-a", Paths::Both, false, PROBE_A),
   ("probe-b", Paths::Both, false, PROBE_B),
   ("probe-trap-gateway", Paths::Gateway, false, TRAP),
   ("probe-trap-response", Paths::Response, false, TRAP),
   ("probe-z", Paths::Both, false, LAST),
];

/// Every log line and every call into Phoenix's handler, in order.
static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
static REWRITTEN: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
static RECEIVED: Mutex<Vec<Received>> = Mutex::new(Vec::new());

/// What Phoenix's handler got.
#[derive(Clone, Debug)]
struct Received {
   name: String,
   ptr:  usize,
   data: Vec<u8>,
}

struct Capture;

impl Log for Capture {
   fn enabled(&self, metadata: &Metadata<'_>) -> bool {
      metadata.target().starts_with("phoenix_runtime")
   }

   fn log(&self, record: &Record<'_>) {
      if self.enabled(record.metadata()) {
         lock(&LINES).push(record.args().to_string());
      }
   }

   fn flush(&self) {}
}

static CAPTURE: Capture = Capture;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
   mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

unsafe extern "C" fn phoenix_handler(
   _store: *mut c_void,
   event: *const GatewayEvent,
   _ctx: *mut c_void,
) -> HandlerResult {
   // SAFETY: the detour passes a live event whose strings outlive the call.
   let event = unsafe { &*event };
   // SAFETY: as above.
   let (name, data) = unsafe {
      (
         slice::from_raw_parts(event.name.ptr, event.name.len),
         slice::from_raw_parts(event.data.ptr, event.data.len),
      )
   };
   let name = String::from_utf8_lossy(name).into_owned();
   lock(&LINES).push(format!("phoenix {name}"));
   lock(&RECEIVED).push(Received {
      name,
      ptr: event.data.ptr as usize,
      data: data.to_vec(),
   });
   HandlerResult::ok(OK)
}

struct Recorder;

impl Platform for Recorder {
   fn send(&self, request: &Request) -> Result<Response, FetchError> {
      Err(FetchError::Platform {
         url:     request.url.clone(),
         message: "no network in tests".to_owned(),
      })
   }

   fn query(&self, _: &Path, _: &str, _: &[String]) -> Result<Rows, StoreError> {
      Err(StoreError::NotStarted)
   }

   fn discord(
      &self,
      _: &str,
      _: &str,
      _: Vec<(String, String)>,
      _: Vec<u8>,
   ) -> Result<Response, DiscordError> {
      Err(DiscordError::NoSession)
   }

   fn authorize(&self, _: &Authorization) -> Result<String, DiscordError> {
      Err(DiscordError::NoSession)
   }

   fn init(&self, _: &Ctx<'_>) -> rquickjs::Result<()> {
      Ok(())
   }

   fn api<'js>(
      &self,
      _: &Ctx<'js>,
      _: &str,
      _: &Permissions,
      _: &Object<'js>,
      _: &Object<'js>,
   ) -> rquickjs::Result<()> {
      Ok(())
   }

   fn unload(&self, _: &Ctx<'_>, _: &str) {}

   fn staff(&self, _: &'static Image<'static>) {}

   fn gateway(&self, _: *mut c_void) {}

   fn rewritten(&self, original: String, shown: String) {
      lock(&REWRITTEN).push((original, shown));
   }

   fn started(&self, _: bool, _: &[String]) {}

   fn refresh(&self) {}

   fn toast(&self, _: &str) {}

   fn notify(&self, _: Notice<'_>) {}
}

static RECORDER: Recorder = Recorder;

/// Starts the runtime once per test process, and serializes the tests, which
/// share its log.
fn started() -> MutexGuard<'static, ()> {
   static STARTED: LazyLock<()> = LazyLock::new(start);
   static SERIAL: Mutex<()> = Mutex::new(());
   let guard = lock(&SERIAL);
   LazyLock::force(&STARTED);
   guard
}

fn start() {
   log::set_logger(&CAPTURE).expect("no other logger in this test process");
   log::set_max_level(LevelFilter::Info);
   let handler = phoenix_handler as *const () as usize;
   let entries = EVENTS.map(|name| {
      GatewayEntry {
         name: name.to_owned(),
         slots: Vec::new(),
         handler,
      }
   });
   let gateway = Gateway {
      originals: EVENTS.iter().map(|_| AtomicUsize::new(handler)).collect(),
      hooked:    EVENTS.iter().map(|_| AtomicU8::new(0)).collect(),
      registry:  GatewayRegistry::from_entries(entries.into()),
      ok:        OK,
   };
   assert!(
      GATEWAY.set(gateway).is_ok(),
      "only these tests set the gateway"
   );
   let registry = &GATEWAY.get().expect("set above").registry;

   let wit = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wit");
   let mut bundled = vec![Plugin {
      name: "js-a".to_owned(),
      code: Code::Js(JS.to_owned()),
   }];
   bundled.extend(PROBES.map(|(name, paths, http, hooks)| {
      Plugin {
         name: name.to_owned(),
         code: Code::Wasm(probe::build(&wit, hooks, paths, http)),
      }
   }));
   let home = std::env::temp_dir().join(format!("sunbird-gateway-tests-{}", std::process::id()));
   let _ = std::fs::remove_dir_all(&home);
   std::fs::create_dir_all(&home).expect("temp home");
   // SAFETY: the test binary's own images stay loaded for the whole process.
   let image = unsafe { Image::loaded() }
      .into_iter()
      .next()
      .expect("a loaded image");
   crate::start_hooked(&RECORDER, image, registry, home, bundled).expect("runtime starts");
   wait_for("every probe registered its hooks", |lines| {
      PROBES
         .iter()
         .all(|(name, ..)| lines.contains(&format!("[{name}] ready")))
   });
}

fn wait_for(what: &str, done: impl Fn(&[String]) -> bool) {
   let deadline = Instant::now() + Duration::from_secs(20);
   while !done(lock(&LINES).as_slice()) {
      assert!(
         Instant::now() < deadline,
         "timed out waiting until {what}: {:#?}",
         lock(&LINES)
      );
      std::thread::sleep(Duration::from_millis(2));
   }
}

/// Sends one event through the detour the way Phoenix's dispatcher does, and
/// returns the data pointer it passed.
fn dispatch(name: &str, data: &[u8]) -> usize {
   let event = GatewayEvent {
      name: RawStr {
         ptr: name.as_ptr(),
         len: name.len(),
      },
      data: RawStr {
         ptr: data.as_ptr(),
         len: data.len(),
      },
      rest: [0; REST_WORDS],
   };
   // SAFETY: the event borrows strings that outlive the call, and the
   // handler behind the registry is `phoenix_handler`.
   let result = unsafe { detour(std::ptr::null_mut(), &raw const event, std::ptr::null_mut()) };
   assert!(result.is(OK), "the detour reports success for {name}");
   data.as_ptr() as usize
}

fn received(name: &str) -> Vec<Received> {
   lock(&RECEIVED)
      .iter()
      .filter(|received| received.name == name)
      .cloned()
      .collect()
}

/// What Phoenix's handler got last for `name`, and whether it was `sent`
/// itself rather than a copy.
fn last_received(name: &str, sent: usize) -> (String, bool) {
   let last = received(name).pop().expect("Phoenix got it");
   (
      String::from_utf8_lossy(&last.data).into_owned(),
      last.ptr == sent,
   )
}

#[derive(Clone, Copy, Debug)]
enum Via {
   Gateway,
   Response,
}

/// Runs `event`'s hooks on `body` the way the platforms do, and returns what
/// Phoenix's handler or the client got.
fn send(via: Via, event: &str, body: &str) -> String {
   match via {
      Via::Gateway => last_received(event, dispatch(event, body.as_bytes())).0,
      Via::Response => {
         let path = format!("/{event}");
         let matched = crate::discord::matching_response_hooks("GET", &path);
         assert!(!matched.is_empty(), "hooks match {path}");
         let (status, body) =
            crate::wasm::imports::intercept_response(&matched, "GET", &path, 200, body.into());
         assert_eq!(status, 200);
         String::from_utf8(body).expect("UTF-8")
      },
   }
}

fn mark() -> usize {
   lock(&LINES).len()
}

/// The lines since `mark` that start with `prefix`, in order.
fn lines_since(mark: usize, prefix: &str) -> Vec<String> {
   lock(&LINES)[mark..]
      .iter()
      .filter(|line| line.starts_with(prefix))
      .cloned()
      .collect()
}

/// The `content` of each payload a hook logged, by its label, since `mark`.
fn seen(mark: usize, plugin: &str, label: &str) -> Vec<String> {
   let prefix = format!("[{plugin}] {label} ");
   lines_since(mark, &prefix)
      .iter()
      .map(|line| {
         let json = serde_json::from_str::<serde_json::Value>(&line[prefix.len()..]);
         json.expect("hooks log JSON")["content"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
      })
      .collect()
}

fn position(mark: usize, prefix: &str) -> usize {
   lock(&LINES)[mark..]
      .iter()
      .position(|line| line.starts_with(prefix))
      .unwrap_or_else(|| panic!("no line starting {prefix:?}"))
}

fn wait_for_line(mark: usize, prefix: &str) {
   wait_for(prefix, |lines| {
      lines[mark..].iter().any(|line| line.starts_with(prefix))
   });
}

/// The rewrites refused since `mark`, by the plugin each names.
fn refusals(mark: usize) -> Vec<String> {
   lines_since(mark, "[probe-")
      .iter()
      .filter(|line| line.contains("dropped a"))
      .map(|line| line[1..line.find(']').unwrap_or(1)].to_owned())
      .collect()
}

#[test]
fn an_edit_reaches_later_hooks_phoenix_and_observers_in_order() {
   let _serial = started();
   let at = mark();
   let input = r#"{"channel_id":"10","content":"hi","id":"1"}"#;
   let got = send(Via::Gateway, "MESSAGE_CREATE", input);
   assert_eq!(got, r#"{"channel_id":"10","content":"a1 edit","id":"1"}"#);
   wait_for_line(at, "[probe-a] o1 ");
   assert_eq!(seen(at, "js-a", "js-before"), ["hi"]);
   assert_eq!(seen(at, "probe-a", "a1"), ["hi +js"]);
   assert_eq!(seen(at, "probe-a", "a2"), ["a1 edit"]);
   assert_eq!(seen(at, "js-a", "js-after"), ["a1 edit"]);
   assert_eq!(seen(at, "probe-a", "o0"), ["a1 edit"]);
   assert_eq!(seen(at, "probe-a", "o1"), ["a1 edit"]);
   let order = [
      "[js-a] js-before ",
      "[probe-a] a1 ",
      "[probe-a] a2 ",
      "phoenix MESSAGE_CREATE",
      "[js-a] js-after ",
      "[probe-a] o0 ",
      "[probe-a] o1 ",
   ]
   .map(|prefix| position(at, prefix));
   assert!(order.is_sorted(), "hooks ran in order: {order:?}");
   assert!(
      lock(&REWRITTEN).contains(&("hi".to_owned(), "a1 edit".to_owned())),
      "the platform heard about the rewritten text"
   );

   // A response's observers see it at their turn, before or after a writer.
   let at = mark();
   let got = send(
      Via::Response,
      "MESSAGE_CREATE",
      r#"{"zeta":1,"content":"hi"}"#,
   );
   assert_eq!(got, r#"{"content":"a1 edit","zeta":1}"#);
   wait_for_line(at, "[probe-a] o1 ");
   assert_eq!(seen(at, "probe-a", "o0"), ["hi"]);
   assert_eq!(seen(at, "probe-a", "a1"), ["hi"]);
   assert_eq!(seen(at, "probe-a", "a2"), ["a1 edit"]);
   assert_eq!(seen(at, "probe-a", "o1"), ["a1 edit"]);
}

#[test]
fn a_refused_link_rolls_back_only_its_hook_between_accepted_edits() {
   let _serial = started();
   for via in [Via::Gateway, Via::Response] {
      let at = mark();
      let got = send(via, "LINKS", r#"{"zeta":1,"content":"hi"}"#);
      assert_eq!(got, r#"{"content":"after","zeta":1}"#, "{via:?}");
      wait_for_line(at, "[probe-a] l-seen ");
      assert_eq!(seen(at, "probe-a", "l2"), ["plain edit"]);
      assert_eq!(seen(at, "probe-a", "l3"), ["plain edit"]);
      assert_eq!(seen(at, "probe-a", "l-seen"), ["after"]);
      assert_eq!(seen(at, "probe-b", "b1"), ["after"]);
      assert_eq!(refusals(at), ["probe-a"]);
      let named = lines_since(at, "[probe-a] dropped a rewrite adding");
      assert_eq!(
         named.len(),
         usize::from(matches!(via, Via::Gateway)),
         "{named:#?}"
      );
      assert!(
         named.iter().all(|line| line.contains("evil.example")),
         "names the host"
      );
   }
}

#[test]
fn a_refused_link_stays_foreign_for_the_next_hook() {
   let _serial = started();
   let input = r#"{"zeta":1, "content":"hi"}"#;
   // Phoenix gets the payload as the tree writes it, the client the bytes.
   let gateway = r#"{"content":"hi","zeta":1}"#;
   for (via, want) in [(Via::Gateway, gateway), (Via::Response, input)] {
      let at = mark();
      assert_eq!(send(via, "REFUSED", input), want, "{via:?}");
      assert_eq!(seen(at, "probe-b", "x2"), ["hi"]);
      assert_eq!(refusals(at), ["probe-a", "probe-b"]);
   }
}

#[test]
fn a_link_a_granted_plugin_added_lets_later_hooks_edit() {
   let _serial = started();
   for via in [Via::Gateway, Via::Response] {
      let at = mark();
      let got = send(via, "GRANTED", r#"{"content":"hi"}"#);
      assert_eq!(
         got, r#"{"content":"see https://evil.example/x again"}"#,
         "{via:?}"
      );
      assert_eq!(seen(at, "probe-a", "g2"), [EVIL]);
      assert_eq!(refusals(at), Vec::<String>::new());
   }
}

#[test]
fn a_trapped_writer_leaves_the_edits_before_it() {
   let _serial = started();
   let traps = [
      (Via::Gateway, "probe-trap-gateway"),
      (Via::Response, "probe-trap-response"),
   ];
   for (via, plugin) in traps {
      let at = mark();
      let got = send(via, "TRAPPED", r#"{"content":"hi"}"#);
      assert_eq!(got, r#"{"content":"kept"}"#, "{via:?}");
      assert_eq!(seen(at, plugin, "t1"), ["kept"]);
      assert_eq!(seen(at, "probe-z", "z1"), ["kept"]);
   }
}

#[test]
fn a_replaced_response_is_checked_and_reaches_later_hooks() {
   let _serial = started();
   let at = mark();
   let got = send(Via::Response, "REPLACE", r#"{"content":"hi"}"#);
   assert_eq!(got, r#"{"content":"replaced"}"#);
   assert_eq!(seen(at, "probe-a", "p2"), ["replaced"]);
   assert_eq!(seen(at, "probe-a", "p3"), ["replaced"]);
   assert_eq!(refusals(at), ["probe-a"]);
}

#[test]
fn a_dropped_event_never_reaches_phoenix() {
   let _serial = started();
   let at = mark();
   dispatch("DROPPED", br#"{"content":"bye"}"#);
   assert_eq!(seen(at, "probe-a", "d1"), ["bye"]);
   assert!(received("DROPPED").is_empty());
}

#[test]
fn js_only_and_wasm_only_events_reach_only_their_hooks() {
   let _serial = started();
   let at = mark();
   let js = |data: &str| last_received("JS_ONLY", dispatch("JS_ONLY", data.as_bytes()));
   let data = r#"{"content":"hi","edit":false}"#;
   assert_eq!(
      js(data),
      (data.to_owned(), true),
      "unchanged, so not copied"
   );
   let (got, same) = js(r#"{"content":"hi","edit":true}"#);
   assert_eq!(
      (got.as_str(), same),
      (r#"{"content":"edited by js","edit":true}"#, false)
   );
   assert_eq!(seen(at, "js-a", "js-only").len(), 2);
   assert_eq!(seen(at, "js-a", "js-only-after").len(), 2);

   let guild = r#"{"id":"20","content":"guild"}"#;
   let got = last_received("GUILD_CREATE", dispatch("GUILD_CREATE", guild.as_bytes()));
   assert_eq!(got, (guild.to_owned(), true));
   wait_for_line(at, "[probe-a] g1 ");
   assert_eq!(seen(at, "probe-a", "g1"), ["guild"]);
   // Trapped probes restart on their own.
   let mut probes = lines_since(at, "[probe-");
   probes.retain(|line| !line.starts_with("[probe-trap-"));
   assert!(
      probes.iter().all(|line| line.starts_with("[probe-a] g1 ")),
      "{probes:#?}"
   );
   let js = lines_since(at, "[js-a] ");
   assert!(js.iter().all(|line| line.contains("js-only")), "{js:#?}");
}

#[test]
fn a_wasm_only_event_does_not_wait_for_the_js_engine() {
   let _serial = started();
   let at = mark();
   let state = STATE.get().expect("started");
   let (held, release) = std::sync::mpsc::channel::<()>();
   let busy = std::thread::scope(|scope| {
      let engine = lock(&state.js);
      scope.spawn(move || {
         dispatch("GUILD_CREATE", br#"{"id":"20","name":"busy"}"#);
         let _ = held.send(());
      });
      // Phoenix's handler gets the event while another thread holds the
      // engine, as a long JS call would.
      let done = release.recv_timeout(Duration::from_secs(2)).is_ok();
      drop(engine);
      done
   });
   assert!(busy, "the detour waited for the JS engine");
   wait_for_line(at, "[probe-a] g1 ");
}

#[test]
fn ready_runs_both_engines_through_intercept_without_a_copy() {
   let _serial = started();
   let at = mark();
   let ready = event("READY").expect("a test event");
   assert_eq!(
      intercept(ready, r#"{"content":"ready","v":10}"#),
      None,
      "unchanged"
   );
   wait_for_line(at, "[probe-a] r1 ");
   assert_eq!(seen(at, "js-a", "js-ready-before"), ["ready"]);
   assert_eq!(seen(at, "probe-a", "r0"), ["ready"]);
   assert_eq!(seen(at, "js-a", "js-ready-after"), ["ready"]);
   assert_eq!(seen(at, "probe-a", "r1"), ["ready"]);
}

#[test]
fn malformed_or_unlistened_payloads_pass_through_untouched() {
   let _serial = started();
   let at = mark();
   for (name, data) in [
      ("MESSAGE_CREATE", &b"{\"content\":\"\xff\xfe\"}"[..]),
      ("MESSAGE_CREATE", &b"{not json"[..]),
      ("UNLISTENED", &br#"{"content":"hi"}"#[..]),
   ] {
      let sent = dispatch(name, data);
      let last = received(name).pop().expect("Phoenix got it");
      assert_eq!((last.ptr, last.data.as_slice()), (sent, data), "{name}");
   }
   // An observer would run on its worker, so give it the time to.
   std::thread::sleep(Duration::from_millis(100));
   let seen = lines_since(at, "[probe-a] ");
   assert!(seen.is_empty(), "no wasm hook saw them: {seen:#?}");

   let before = lock(&RECEIVED).len();
   dispatch("NOT_IN_THE_REGISTRY", b"{}");
   assert_eq!(lock(&RECEIVED).len(), before, "an unknown event is dropped");
}
