import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { verifyStaticAnonymousEntry } from "../extensions/loop-sec/authBoundary.ts";
import { verifyStaticPublicEntry } from "../extensions/loop-sec/pathVerifier.ts";

function root(): string { return fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-auth-")); }

test("Kotlin @PermitAll alone does not prove an anonymous HTTP request", () => {
  const cwd = root();
  fs.writeFileSync(path.join(cwd, "Audit.kt"), ["@RestController", "class Audit {", " @PermitAll",
    ' @GetMapping("/run")', " fun handle(cmd: String) {", "  java.lang.Runtime.getRuntime().exec(cmd)", " }", "}"].join("\n"));
  const point = { file: "Audit.kt", line: 5 };
  assert.equal(verifyStaticPublicEntry(cwd, point).status, "supported", "the route exists in source");
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "unknown", "method annotation is not an HTTP rule");
  const config = ["@Bean", "fun chain(http: HttpSecurity): SecurityFilterChain {", " http {", "  authorizeHttpRequests {",
    '   authorize("/run", permitAll)', "   authorize(anyRequest, authenticated)", "  }", " }", " return http.build()", "}"];
  const write = () => fs.writeFileSync(path.join(cwd, "Security.kt"), config.join("\n") + "\n");
  write();
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "supported");
  config[4] = '   authorize("/other", permitAll) // "/run"';
  write();
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "unknown", "comment text cannot supply the matched path");
  config[4] = '   authorize("/run", permitAll)';
  config.splice(4, 0, '   authorize("/run", authenticated)');
  write();
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "unknown", "an earlier matching rule wins");
  config.splice(4, 1);
  config[0] = "// @Bean";
  write();
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "unknown", "an unregistered method is not a filter chain");
  config[0] = "@Bean";
  config.splice(7, 0, " http.addFilterBefore(authFilter, BasicAuthenticationFilter::class.java)");
  write();
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "unknown", "custom filters need their own audit");
});

test("Java Spring security rule must match the route and precede broader authentication", () => {
  const cwd = root();
  fs.writeFileSync(path.join(cwd, "Routes.java"), ["@RestController public class Routes {", " @PermitAll",
    ' @GetMapping("/run")', " public void handle(String cmd) {", "  java.lang.Runtime.getRuntime().exec(cmd);", " }", "}"].join("\n"));
  const point = { file: "Routes.java", line: 4 };
  assert.equal(verifyStaticPublicEntry(cwd, point).status, "supported");
  const config = ["@Bean", "public SecurityFilterChain chain(HttpSecurity http) throws Exception {",
    " http.authorizeHttpRequests(auth -> auth", '  .requestMatchers("/run").permitAll()',
    "  .anyRequest().authenticated()", " );", " return http.build();", "}"];
  const write = () => fs.writeFileSync(path.join(cwd, "Security.java"), config.join("\n") + "\n");
  write();
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "supported");
  config.splice(3, 0, '  .requestMatchers("/**").authenticated()');
  write();
  assert.equal(verifyStaticAnonymousEntry(cwd, point).status, "unknown");
});

test("Ruby and Rust routes with other source files do not prove an anonymous entry", () => {
  const ruby = root();
  fs.writeFileSync(path.join(ruby, "app.rb"), "require 'sinatra'\nget '/run' do\n Kernel.system(params[:cmd])\nend\n");
  assert.equal(verifyStaticPublicEntry(ruby, { file: "app.rb", line: 2 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(ruby, { file: "app.rb", line: 2 }).status, "supported");
  fs.writeFileSync(path.join(ruby, "auth.rb"), "before do\n authenticate!\nend\n");
  assert.equal(verifyStaticPublicEntry(ruby, { file: "app.rb", line: 2 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(ruby, { file: "app.rb", line: 2 }).status, "unknown");

  const rust = root();
  fs.writeFileSync(path.join(rust, "app.rs"), ["fn app() -> axum::Router {",
    ' axum::Router::new().route("/run", axum::routing::post(handler))', "}",
    "async fn handler(input: String) {}"].join("\n"));
  assert.equal(verifyStaticPublicEntry(rust, { file: "app.rs", line: 2 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(rust, { file: "app.rs", line: 2 }).status, "supported");
  fs.writeFileSync(path.join(rust, "auth.rs"), "fn secure(router: axum::Router) -> axum::Router { router.layer(auth) }\n");
  assert.equal(verifyStaticPublicEntry(rust, { file: "app.rs", line: 2 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(rust, { file: "app.rs", line: 2 }).status, "unknown");
});
