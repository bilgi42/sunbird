//! Builds small wasm plugins for the hook tests from a list of hooks, so the
//! tests run the real wasm host without a wasm toolchain.

use std::path::Path;

use wit_component::{
   ComponentEncoder,
   StringEncoding,
};
use wit_parser::{
   Resolve,
   SizeAlign,
};

/// What a rewrite hook does after logging the payload it saw.
#[derive(Clone, Copy)]
pub enum Act {
   Keep,
   /// Sets `content` to this text.
   Content(&'static str),
   Drop,
   /// Sets `content` to this text, then traps.
   Trap(&'static str),
   /// Answers a response with this body and status 200.
   Replace(&'static str),
}

/// A hook on an event, and on the responses to paths under `/<event>`. A hook
/// without an act observes; one with an act rewrites. Each call logs
/// `"<label> <payload json>"`.
pub type Hook = (&'static str, &'static str, Option<Act>);

/// Which of a hook's two places a probe registers it for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Paths {
   Both,
   Gateway,
   Response,
}

/// The plugin as a packed component, with an empty manifest. With `http`, it
/// holds the grant that lets its rewrites point Discord at any host.
pub fn build(wit: &Path, hooks: &[Hook], paths: Paths, http: bool) -> Vec<u8> {
   // The component imports only what the module does, so its grants.
   let world = "package sunbird:probe;
      world probe {
         include sunbird:plugin/base@0.1.0;
         include sunbird:plugin/with-rewrite@0.1.0;
         include sunbird:plugin/with-discord-write@0.1.0;
         include sunbird:plugin/with-http@0.1.0;
         export sunbird:plugin/gateway-handler@0.1.0;
         export sunbird:plugin/rewrite-handler@0.1.0;
         export sunbird:plugin/discord-handler@0.1.0;
         export sunbird:plugin/discord-write-handler@0.1.0;
      }";
   let mut resolve = Resolve::default();
   resolve.push_dir(wit).expect("the repo's WIT parses");
   let package = resolve
      .push_str("probe.wit", world)
      .expect("the probe world parses");
   let world = resolve
      .select_world(&[package], Some("probe"))
      .expect("probe world");
   let wat = core_module(hooks, paths, http, body_offset(&resolve));
   let mut module = wat::parse_str(wat).expect("the probe's WAT parses");
   wit_component::embed_component_metadata(
      &mut module,
      &resolve,
      world,
      StringEncoding::UTF8,
      false,
   )
   .expect("metadata embeds");
   ComponentEncoder::default()
      .module(&module)
      .expect("module decodes")
      .validate(true)
      .encode()
      .expect("component encodes")
}

/// Where `on-response` finds its body handle among the parameters the host
/// writes to memory, since they are too many to pass flat.
fn body_offset(resolve: &Resolve) -> usize {
   let (_, handler) = resolve
      .interfaces
      .iter()
      .find(|(_, interface)| interface.name.as_deref() == Some("discord-write-handler"))
      .expect("discord-write-handler");
   let params = &handler.functions["on-response"].params;
   let mut sizes = SizeAlign::default();
   sizes.fill(resolve).expect("sizes");
   let offsets = sizes.field_offsets(params.iter().map(|param| &param.ty));
   offsets.last().expect("a body parameter").0.size_wasm32()
}

/// Strings start here; below it are the return areas: imports' at 0 and 8,
/// `init`'s zeroed `ok` at 16, and `on-response`'s option at 24.
const DATA: usize = 64;

/// Lays strings out in the data segment.
#[derive(Default)]
struct Strings(Vec<u8>);

impl Strings {
   /// `text`'s place and length.
   fn place(&mut self, text: &str) -> (usize, usize) {
      let at = DATA + self.0.len();
      self.0.extend_from_slice(text.as_bytes());
      (at, text.len())
   }

   /// `text` as `(i32.const ptr) (i32.const len)`.
   fn add(&mut self, text: &str) -> String {
      let (at, len) = self.place(text);
      format!("(i32.const {at}) (i32.const {len})")
   }
}

fn core_module(hooks: &[Hook], paths: Paths, http: bool, body: usize) -> String {
   let mut strings = Strings::default();
   let (mut init, mut run) = (Vec::new(), Vec::new());
   for (tag, &(event, label, act)) in hooks.iter().enumerate() {
      let (gateway, response) = if act.is_some() {
         ("intercept", "intercept_responses")
      } else {
         ("subscribe", "observe")
      };
      if paths != Paths::Response {
         let name = strings.add(event);
         // No channel, guild or author filter, and results at 0.
         let filter = "(i32.const 0) (i64.const 0) ".repeat(3);
         init.push(format!(
            "(call ${gateway} (i32.const {tag}) {name} {filter} (i32.const 0))"
         ));
      }
      if paths != Paths::Gateway {
         // Any method, at `endpoint::path(pattern { prefix, suffix: none })`.
         let prefix = strings.add(&format!("/{event}"));
         let route = format!("(i32.const 0) (i32.const 0) (i32.const 1) {prefix} (i32.const 0)");
         init.push(format!(
            "(drop (call ${response} (i32.const {tag}) {route} (i32.const 0) (i32.const 0)))"
         ));
      }
      let label = strings.add(&format!("{label} "));
      let mut content = |text: &str| {
         let key = strings.add("content");
         let json = strings.add(&serde_json::to_string(text).expect("a string"));
         format!("(drop (call $set (local.get $value) {key} {json}))")
      };
      let act = match act {
         None | Some(Act::Keep) => String::new(),
         Some(Act::Content(text)) => content(text),
         Some(Act::Drop) => "(return (i32.const 1))".to_owned(),
         Some(Act::Trap(text)) => format!("{} unreachable", content(text)),
         Some(Act::Replace(text)) => {
            let (at, len) = strings.place(text);
            format!(
               "(i32.store8 (i32.const 24) (i32.const 1))
                (i32.store16 offset=28 (i32.const 0) (i32.const 200))
                (i32.store offset=32 (i32.const 0) (i32.const {at}))
                (i32.store offset=36 (i32.const 0) (i32.const {len}))"
            )
         },
      };
      run.push(format!(
         "(if (i32.eq (local.get $tag) (i32.const {tag})) (then
            (call $say {label} (local.get $value)) {act} (return (i32.const 0))))"
      ));
   }
   let ready = strings.add("ready");
   // Never called: importing it keeps the grant.
   let (grant, call_grant) = if http {
      (
         r#"(import "sunbird:plugin/http@0.1.0" "require-grant" (func $grant))"#,
         "(call $grant)",
      )
   } else {
      ("", "")
   };
   let heap = (DATA + strings.0.len()).next_multiple_of(8);
   let data = strings
      .0
      .iter()
      .fold(String::new(), |data, byte| format!("{data}\\{byte:02x}"));
   format!(
      r#"(module {IMPORTS} {grant}
  (global $heap (mut i32) (i32.const {heap}))
  (global $body i32 (i32.const {body}))
  (data (i32.const {DATA}) "{data}")

  ;; Runs hook `tag` on `value` and returns its gateway verdict.
  (func $run (param $tag i32) (param $value i32) (result i32)
    {run}
    (i32.const 0))

  (func (export "sunbird:plugin/lifecycle@0.1.0#init") (result i32)
    {init}
    (if (i32.const 0) (then {call_grant}))
    (call $log (i32.const 1) {ready})
    (i32.const 16))
  {FUNCTIONS})"#,
      init = init.join("\n"),
      run = run.join("\n"),
   )
}

const IMPORTS: &str = r#"
  (type $hook (func (param i32 i32 i32 i32 i64 i32 i64 i32 i64 i32)))
  (type $route (func (param i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "sunbird:plugin/log@0.1.0" "write" (func $log (param i32 i32 i32)))
  (import "sunbird:plugin/gateway@0.1.0" "subscribe" (func $subscribe (type $hook)))
  (import "sunbird:plugin/rewrite@0.1.0" "intercept" (func $intercept (type $hook)))
  (import "sunbird:plugin/gateway@0.1.0" "[method]payload.json"
    (func $payload_json (param i32) (result i32)))
  (import "sunbird:plugin/gateway@0.1.0" "[resource-drop]payload" (func $drop_payload (param i32)))
  (import "sunbird:plugin/json@0.1.0" "[method]value.to-text" (func $to_text (param i32 i32)))
  (import "sunbird:plugin/json@0.1.0" "[method]value.set"
    (func $set (param i32 i32 i32 i32 i32) (result i32)))
  (import "sunbird:plugin/json@0.1.0" "[resource-drop]value" (func $drop_value (param i32)))
  (import "sunbird:plugin/discord@0.1.0" "observe" (func $observe (type $route)))
  (import "sunbird:plugin/discord-write@0.1.0" "intercept-responses"
    (func $intercept_responses (type $route)))
  (import "sunbird:plugin/entities@0.1.0" "[method]body.json" (func $body_json (param i32 i32)))
  (import "sunbird:plugin/entities@0.1.0" "[resource-drop]body" (func $drop_body (param i32)))"#;

/// What every probe defines whatever its hooks.
const FUNCTIONS: &str = r#"
  (memory (export "memory") 1)
  (@custom "sunbird:manifest" "{}")

  ;; A bump allocator that grows memory as needed and copies on a resize.
  (func $realloc (export "cabi_realloc")
    (param $old i32) (param $old_size i32) (param $align i32) (param $size i32) (result i32)
    (local $at i32)
    (local.set $at (i32.and (i32.add (global.get $heap) (i32.sub (local.get $align) (i32.const 1)))
      (i32.sub (i32.const 0) (local.get $align))))
    (global.set $heap (i32.add (local.get $at) (local.get $size)))
    (block $done (loop $grow
      (br_if $done (i32.le_u (global.get $heap) (i32.shl (memory.size) (i32.const 16))))
      (drop (memory.grow (i32.const 1)))
      (br $grow)))
    (if (local.get $old)
      (then (memory.copy (local.get $at) (local.get $old) (local.get $old_size))))
    (local.get $at))

  ;; Logs the label followed by the value's JSON.
  (func $say (param $label i32) (param $len i32) (param $value i32)
    (local $line i32) (local $total i32)
    (call $to_text (local.get $value) (i32.const 0))
    (local.set $total (i32.add (i32.load offset=4 (i32.const 0)) (local.get $len)))
    (local.set $line (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (local.get $total)))
    (memory.copy (local.get $line) (local.get $label) (local.get $len))
    (memory.copy (i32.add (local.get $line) (local.get $len))
      (i32.load (i32.const 0)) (i32.load offset=4 (i32.const 0)))
    (call $log (i32.const 1) (local.get $line) (local.get $total)))

  (func $event (param $tag i32) (param $payload i32) (result i32)
    (local $value i32) (local $verdict i32)
    (local.set $value (call $payload_json (local.get $payload)))
    (local.set $verdict (call $run (local.get $tag) (local.get $value)))
    (call $drop_value (local.get $value))
    (call $drop_payload (local.get $payload))
    (local.get $verdict))

  ;; The parameters arrive in memory: the tag first, the body handle at $body.
  (func $response (param $params i32) (result i32) (local $body i32) (local $value i32)
    (local.set $body (i32.load (i32.add (local.get $params) (global.get $body))))
    (call $body_json (local.get $body) (i32.const 8))
    (local.set $value (i32.load offset=12 (i32.const 0)))
    (i32.store8 (i32.const 24) (i32.const 0))
    (drop (call $run (i32.load (local.get $params)) (local.get $value)))
    (call $drop_value (local.get $value))
    (call $drop_body (local.get $body))
    (i32.const 24))

  (func (export "sunbird:plugin/lifecycle@0.1.0#deferred") (param i32 i64))
  (func (export "sunbird:plugin/rewrite-handler@0.1.0#on-event") (param i32 i32) (result i32)
    (call $event (local.get 0) (local.get 1)))
  (func (export "sunbird:plugin/gateway-handler@0.1.0#on-event") (param i32 i32)
    (drop (call $event (local.get 0) (local.get 1))))
  (func (export "sunbird:plugin/discord-write-handler@0.1.0#on-response") (param i32) (result i32)
    (call $response (local.get 0)))
  (func (export "sunbird:plugin/discord-write-handler@0.1.0#on-request") (param i32) (result i32)
    unreachable)
  (func (export "sunbird:plugin/discord-handler@0.1.0#on-response") (param i32)
    (drop (call $response (local.get 0))))"#;
