#include <doctest.h>

#include <string>
#include <string_view>

#include "TestSupport.h"
#include "cli/Commands.h"
#include "cli/Options.h"
#include "ppl/TokenAttribute.h"
#include "util/StrHelpers.h"

using esptool::cli::Options;
using esptool::cli::ParseOptions;
using esptool::test::WideArgv;
using esptool::text::ToUtf8;

namespace {

[[nodiscard]] Options MustParse(std::initializer_list<std::wstring_view> args) {
  WideArgv argv(args);
  Options out;
  std::string error;
  const bool ok = ParseOptions(argv.argc(), argv.argv(), out, error);
  REQUIRE(ok);
  CHECK(error.empty());
  return out;
}

void MustReject(std::initializer_list<std::wstring_view> args,
                std::string_view expected) {
  WideArgv argv(args);
  Options out;
  std::string error;
  const bool ok = ParseOptions(argv.argc(), argv.argv(), out, error);
  REQUIRE_FALSE(ok);
  REQUIRE(error == expected);
}

void CheckDefaults(const Options& out) {
  CHECK(out.pipe_name == "esptool");
  CHECK(out.service_name == "esptool");
  CHECK(out.duration_ms == 5000);
  CHECK(out.max_notifications == 10);
  CHECK(out.collection_type == 2);
  CHECK(out.collection_lifetime == 1);
  CHECK_FALSE(out.duration_set);
  CHECK_FALSE(out.collection_type_set);
  CHECK_FALSE(out.help);
  CHECK_FALSE(out.verbose);
  CHECK_FALSE(out.no_provision);
  CHECK_FALSE(out.isolated);
  CHECK_FALSE(out.json);
  CHECK_FALSE(out.iocp);
  CHECK_FALSE(out.enforce_compat);
  CHECK_FALSE(out.fresh);
  CHECK_FALSE(out.all);
  CHECK_FALSE(out.from_notify);
  CHECK_FALSE(out.duplicate);
  CHECK_FALSE(out.context_set);
  CHECK_FALSE(out.context_enum);
  CHECK_FALSE(out.enum_ids);
  CHECK_FALSE(out.open_collection);
  CHECK_FALSE(out.worker);
}

}  // namespace

TEST_CASE("ParseOptions applies documented defaults") {
  const Options out = MustParse({});
  CHECK(out.command.empty());
  CHECK(out.pipe_name == "esptool");
  CHECK(out.service_name == "esptool");
  CHECK(out.duration_ms == 5000);
  CHECK(out.max_notifications == 10);
  CHECK(out.collection_type == 2);
  CHECK(out.collection_lifetime == 1);
  CHECK_FALSE(out.duration_set);
  CHECK_FALSE(out.collection_type_set);
}

TEST_CASE("ParseOptions treats the first non-flag as the command") {
  const Options out = MustParse({L"monitor", L"extra", L"args"});
  CHECK(out.command == "monitor");
  REQUIRE(out.positional.size() == 2);
  CHECK(out.positional[0] == "extra");
  CHECK(out.positional[1] == "args");
}

TEST_CASE("ParseOptions accepts every string flag as a following token") {
  const Options out = MustParse({
      L"refs",      L"--dll",        L"esp.dll", L"--rules",
      L"rules.xml", L"--log",        L"log.txt", L"--pipe",
      L"pipe-a",    L"--service",    L"svc-a",   L"--level",
      L"debug",     L"--permission", L"full",    L"--guid",
      L"{guid}",    L"--kind",       L"file",    L"--pid",
      L"self",      L"--tid",        L"4",       L"--path",
      L"C:\\tmp",   L"--file-id",    L"aabb",    L"--volume",
      L"{vol}",     L"--stream",     L":s",      L"--name",
      L"Default",   L"--event-id",   L"9",       L"--properties",
      L"1,2",       L"--supported",  L"3",
  });
  CHECK(out.command == "refs");
  CHECK(out.dll_path == "esp.dll");
  CHECK(out.rules_path == "rules.xml");
  CHECK(out.log_path == "log.txt");
  CHECK(out.pipe_name == "pipe-a");
  CHECK(out.service_name == "svc-a");
  CHECK(out.level == "debug");
  CHECK(out.permission == "full");
  CHECK(out.guid == "{guid}");
  CHECK(out.kind == "file");
  CHECK(out.pid == "self");
  CHECK(out.tid == "4");
  CHECK(out.path == "C:\\tmp");
  CHECK(out.file_id == "aabb");
  CHECK(out.volume == "{vol}");
  CHECK(out.stream == ":s");
  CHECK(out.object_name == "Default");
  CHECK(out.event_id == "9");
  CHECK(out.properties == "1,2");
  CHECK(out.supported == "3");
}

TEST_CASE("ParseOptions accepts every string flag in equals form") {
  const Options out = MustParse({
      L"query",
      L"--dll=esp2.dll",
      L"--rules=r2.xml",
      L"--log=l2.txt",
      L"--pipe=pipe-b",
      L"--service=svc-b",
      L"--level=warn",
      L"--permission=restricted",
      L"--guid=id2",
      L"--kind=reg",
      L"--pid=8",
      L"--tid=self",
      L"--path=D:\\x",
      L"--file-id=ccdd",
      L"--volume=vol2",
      L"--stream=:alt",
      L"--name=WinSta0",
      L"--event-id=12",
      L"--properties=4,5",
      L"--supported=6",
  });
  CHECK(out.command == "query");
  CHECK(out.dll_path == "esp2.dll");
  CHECK(out.rules_path == "r2.xml");
  CHECK(out.log_path == "l2.txt");
  CHECK(out.pipe_name == "pipe-b");
  CHECK(out.service_name == "svc-b");
  CHECK(out.level == "warn");
  CHECK(out.permission == "restricted");
  CHECK(out.guid == "id2");
  CHECK(out.kind == "reg");
  CHECK(out.pid == "8");
  CHECK(out.tid == "self");
  CHECK(out.path == "D:\\x");
  CHECK(out.file_id == "ccdd");
  CHECK(out.volume == "vol2");
  CHECK(out.stream == ":alt");
  CHECK(out.object_name == "WinSta0");
  CHECK(out.event_id == "12");
  CHECK(out.properties == "4,5");
  CHECK(out.supported == "6");
}

TEST_CASE("ParseOptions accepts every bool flag") {
  const Options all = MustParse({
      L"exercise",
      L"--help",
      L"--verbose",
      L"--no-auto-provision",
      L"--isolated",
      L"--json",
      L"--iocp",
      L"--enforce-compat",
      L"--fresh",
      L"--all",
      L"--from-notify",
      L"--duplicate",
      L"--context-set",
      L"--context-enum",
      L"--enum-ids",
      L"--open",
      L"--worker",
  });
  CHECK(all.command == "exercise");
  CHECK(all.help);
  CHECK(all.verbose);
  CHECK(all.no_auto_provision);
  CHECK(all.isolated);
  CHECK(all.json);
  CHECK(all.iocp);
  CHECK(all.enforce_compat);
  CHECK(all.fresh);
  CHECK(all.all);
  CHECK(all.from_notify);
  CHECK(all.duplicate);
  CHECK(all.context_set);
  CHECK(all.context_enum);
  CHECK(all.enum_ids);
  CHECK(all.open_collection);
  CHECK(all.worker);

  const Options prov_flags = MustParse({
      L"exercise",
      L"--no-provision",
      L"--no-hop",
      L"--clear-attribute",
  });
  CHECK(prov_flags.no_provision);
  CHECK(prov_flags.no_hop);
  CHECK(prov_flags.clear_attribute);

  const Options force_flags = MustParse({
      L"exercise",
      L"--force-provision",
      L"--force-hop",
  });
  CHECK(force_flags.force_provision);
  CHECK(force_flags.force_hop);

  const Options shorts = MustParse({L"status", L"-h", L"-v"});
  CHECK(shorts.command == "status");
  CHECK(shorts.help);
  CHECK(shorts.verbose);
}

TEST_CASE("ParseOptions accepts every count flag as a following token") {
  const Options out = MustParse({L"monitor", L"--duration", L"14000", L"--max",
                                 L"20", L"--type", L"3", L"--lifetime", L"2"});
  CHECK(out.command == "monitor");
  CHECK(out.duration_ms == 14000);
  CHECK(out.max_notifications == 20);
  CHECK(out.collection_type == 3);
  CHECK(out.collection_lifetime == 2);
  CHECK(out.duration_set);
  CHECK(out.max_notifications_set);
  CHECK(out.collection_type_set);
}

TEST_CASE("ParseOptions accepts every count flag in equals form") {
  const Options out = MustParse({L"collections", L"--duration=1", L"--max=0",
                                 L"--type=1", L"--lifetime=3"});
  CHECK(out.command == "collections");
  CHECK(out.duration_ms == 1);
  CHECK(out.max_notifications == 0);
  CHECK(out.collection_type == 1);
  CHECK(out.collection_lifetime == 3);
  CHECK(out.duration_set);
  CHECK(out.max_notifications_set);
  CHECK(out.collection_type_set);
}

TEST_CASE(
    "ParseOptions leaves count-set flags false without count options") {
  const Options out = MustParse({L"status"});
  CHECK_FALSE(out.duration_set);
  CHECK_FALSE(out.max_notifications_set);
  CHECK_FALSE(out.collection_type_set);
}

TEST_CASE(
    "ParseOptions sets max_notifications_set when --max is present") {
  const Options out =
      MustParse({L"monitor", L"--max", L"7", L"--lifetime", L"3"});
  CHECK(out.max_notifications == 7);
  CHECK(out.collection_lifetime == 3);
  CHECK(out.max_notifications_set);
  CHECK_FALSE(out.duration_set);
  CHECK_FALSE(out.collection_type_set);
  CHECK(out.duration_ms == 5000);
  CHECK(out.collection_type == 2);
}

TEST_CASE("ParseOptions rejects a missing value for every string flag") {
  const wchar_t* flags[] = {
      L"--dll",        L"--rules",      L"--log",      L"--pipe",
      L"--service",    L"--level",      L"--permission", L"--guid",
      L"--kind",       L"--pid",        L"--tid",      L"--path",
      L"--file-id",    L"--volume",     L"--stream",   L"--name",
      L"--event-id",   L"--properties", L"--supported",
  };
  for (const wchar_t* flag : flags) {
    MustReject({flag}, std::string("missing value for ") + ToUtf8(flag));
  }
}

TEST_CASE("ParseOptions rejects a missing value for every count flag") {
  const wchar_t* flags[] = {L"--duration", L"--max", L"--type", L"--lifetime"};
  for (const wchar_t* flag : flags) {
    MustReject({flag}, std::string("missing value for ") + ToUtf8(flag));
  }
}

TEST_CASE("A missing argument never consumes a scope selector") {
  for (const auto* value : {L"--rule-id=bad", L"--remove-rule", L"--enable-rule",
                            L"--disable-rule", L"--guid", L"--rules", L"--queue-guid",
                            L"--lifetime", L"--collection-lifetime=2", L"--all",
                            L"--all-client", L"--clear-queue", L"--add-or-replace",
                            L"--replace-all", L"--fresh", L"--mvi-guid"}) {
    MustReject({L"--client-name", value}, "missing value for --client-name");
  }
  MustReject({L"--collection-add", L"--guid=bad"}, "missing value for --collection-add");
  const auto literal = MustParse({L"match-pattern", L"--input=--rule-id=123", L"--pattern", L"-1"});
  CHECK(literal.pattern_input == "--rule-id=123");
  CHECK(literal.rule_id.empty());
  CHECK(literal.pattern == "-1");
}

TEST_CASE("ParseOptions rejects an invalid count") {
  MustReject({L"--duration", L"abc"}, "invalid value for --duration: abc");
  MustReject({L"--max", L"-1"}, "invalid value for --max: -1");
  MustReject({L"--type="}, "invalid value for --type: ");
  MustReject({L"--lifetime", L"nope"}, "invalid value for --lifetime: nope");
  MustReject({L"--duration=0x100000000"},
             "invalid value for --duration: 0x100000000");
}

TEST_CASE("ParseOptions rejects an unknown option including removed --target") {
  MustReject({L"--not-a-flag"}, "unknown option: --not-a-flag");
  MustReject({L"status", L"-x"}, "unknown option: -x");
  MustReject({L"status", L"--target", L"sel"}, "unknown option: --target");
  MustReject({L"status", L"--target=other"}, "unknown option: --target=other");
}

TEST_CASE("ParseOptions treats a lone dash as a non-flag token") {
  const Options as_command = MustParse({L"-", L"--dll", L"esp.dll"});
  CHECK(as_command.command == "-");
  CHECK(as_command.dll_path == "esp.dll");
  CHECK(as_command.positional.empty());

  const Options as_positional = MustParse({L"refs", L"-"});
  CHECK(as_positional.command == "refs");
  REQUIRE(as_positional.positional.size() == 1);
  CHECK(as_positional.positional[0] == "-");
}

TEST_CASE("ParseOptions stops option parsing at a double dash") {
  const Options out = MustParse(
      {L"monitor", L"--verbose", L"--", L"--dll", L"not-a-flag", L"-v"});
  CHECK(out.command == "monitor");
  CHECK(out.verbose);
  CHECK(out.dll_path.empty());
  REQUIRE(out.positional.size() == 3);
  CHECK(out.positional[0] == "--dll");
  CHECK(out.positional[1] == "not-a-flag");
  CHECK(out.positional[2] == "-v");
}

TEST_CASE("ParseOptions resets prior state on every call") {
  WideArgv first({L"--dll", L"old.dll", L"--verbose", L"--duration", L"99",
                  L"--type", L"3", L"monitor", L"left"});
  Options out;
  std::string error;
  REQUIRE(ParseOptions(first.argc(), first.argv(), out, error));
  CHECK(out.dll_path == "old.dll");
  CHECK(out.verbose);
  CHECK(out.duration_set);
  CHECK(out.collection_type_set);

  WideArgv second({L"status"});
  REQUIRE(ParseOptions(second.argc(), second.argv(), out, error));
  CHECK(out.command == "status");
  CHECK(out.dll_path.empty());
  CHECK(out.positional.empty());
  CheckDefaults(out);
}

TEST_CASE("ParseOptions rejects mutually exclusive option pairs") {
  MustReject({L"monitor", L"--no-provision", L"--force-provision"},
             "cannot specify both --no-provision and --force-provision");
  MustReject({L"monitor", L"--no-provision", L"--permission", L"restricted"},
             "cannot specify both --no-provision and --permission");
  MustReject({L"monitor", L"--no-hop", L"--force-hop"},
             "cannot specify both --no-hop and --force-hop");
}

TEST_CASE("ParseOptions validates --permission values strictly as 1|2|none") {
  MustReject({L"connect", L"--permission", L"invalid-perm"},
             "invalid value for --permission: invalid-perm");
  MustReject({L"connect", L"--permission", L"abcd"},
             "invalid value for --permission: abcd");
  MustReject({L"connect", L"--permission", L"mvi"},
             "invalid value for --permission: mvi");
  MustReject({L"connect", L"--permission", L"0x4D564900"},
             "invalid value for --permission: 0x4D564900");
  MustReject({L"connect", L"--permission", L"10000000"},
             "invalid value for --permission: 10000000");
  MustReject({L"connect", L"--permission", L"0"},
             "invalid value for --permission: 0");
  MustReject({L"connect", L"--permission", L"3"},
             "invalid value for --permission: 3");

  const Options full = MustParse({L"connect", L"--permission", L"full"});
  CHECK(full.permission == "full");
  CHECK_FALSE(full.permission_none);

  const Options restr = MustParse({L"connect", L"--permission", L"restricted"});
  CHECK(restr.permission == "restricted");

  const Options mon = MustParse({L"connect", L"--permission", L"monitoring"});
  CHECK(mon.permission == "monitoring");

  const Options p1 = MustParse({L"connect", L"--permission", L"1"});
  CHECK(p1.permission == "1");

  const Options p2 = MustParse({L"connect", L"--permission", L"2"});
  CHECK(p2.permission == "2");

  const Options none_opt = MustParse({L"connect", L"--permission", L"none"});
  CHECK(none_opt.permission == "none");
  CHECK(none_opt.permission_none);
}

TEST_CASE("ParseOptions validates --level values fail-closed and tracks log_set") {
  MustReject({L"status", L"--level", L"invalid"},
             "invalid value for --level: invalid");
  MustReject({L"status", L"--level=abcd"},
             "invalid value for --level: abcd");

  const Options info = MustParse({L"status", L"--level", L"INFO"});
  CHECK(info.level == "INFO");
  CHECK_FALSE(info.log_set);

  const Options empty_log = MustParse({L"status", L"--log="});
  CHECK(empty_log.log_set);
  CHECK(empty_log.log_path.empty());
}

TEST_CASE("EvaluateTrustPlan decision table covers all matrix branches") {
  using esptool::cli::EvaluateTrustPlan;
  using esptool::cli::ProvisioningContext;
  using esptool::cli::TrustPlan;

  // Branch 1: Explicit --no-provision
  {
    Options opt;
    opt.command = "monitor";
    opt.no_provision = true;
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK(plan.effective_no_provision);
    CHECK_FALSE(plan.stamp_needed);
    CHECK_FALSE(plan.child_required);
  }

  // Branch 2: Explicit --force-provision on test-signing non-PPL
  {
    Options opt;
    opt.command = "monitor";
    opt.force_provision = true;
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK_FALSE(plan.effective_no_provision);
    CHECK(plan.stamp_needed);
    CHECK(plan.child_required);
  }

  // Branch 3: Explicit --permission restricted on test-signing non-PPL
  {
    Options opt;
    opt.command = "connect";
    opt.permission = "restricted";
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK_FALSE(plan.effective_no_provision);
    CHECK(plan.target_permission == esptool::ppl::kWespPermissionRestricted);
    CHECK(plan.stamp_needed);
    CHECK(plan.child_required);
  }

  // Branch 4: Explicit --no-auto-provision disables auto-detection
  {
    Options opt;
    opt.command = "monitor";
    opt.no_auto_provision = true;
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK_FALSE(plan.effective_no_provision);
    CHECK(plan.stamp_needed);
    CHECK(plan.child_required);
  }

  // Branch 5: Default auto-detection on test-signing non-PPL sets
  // effective_no_provision
  {
    Options opt;
    opt.command = "monitor";
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK(plan.effective_no_provision);
    CHECK(plan.auto_no_provision_applied);
    CHECK_FALSE(plan.stamp_needed);
    CHECK_FALSE(plan.clean_needed);
    CHECK_FALSE(plan.child_required);
  }

  // Branch 6: Pre-existing attribute on test-signing non-PPL triggers
  // clean_needed & child_required
  {
    Options opt;
    opt.command = "monitor";
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    ctx.attribute_present = true;
    ctx.attribute_permission = esptool::ppl::kWespPermissionRestricted;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK(plan.effective_no_provision);
    CHECK(plan.clean_needed);
    CHECK(plan.child_required);
  }

  // Branch 7: Production / AM-PPL requires attribute; if missing on token,
  // stamps via child
  {
    Options opt;
    opt.command = "monitor";
    ProvisioningContext ctx;
    ctx.test_signing = false;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK_FALSE(plan.effective_no_provision);
    CHECK(plan.stamp_needed);
    CHECK(plan.child_required);
  }

  // Branch 8: Production / AM-PPL with matching attribute already present runs
  // directly
  {
    Options opt;
    opt.command = "monitor";
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = true;
    ctx.attribute_present = true;
    ctx.attribute_permission = esptool::ppl::kWespPermissionFull;  // Full
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt, ctx, plan, err));
    CHECK_FALSE(plan.effective_no_provision);
    CHECK_FALSE(plan.stamp_needed);
    CHECK_FALSE(plan.child_required);
  }

  // Branch 9: Hop flag overrides: --no-hop suppresses hop, --force-hop demands
  // hop, --worker suppresses hop
  {
    Options opt_nohop;
    opt_nohop.command = "monitor";
    opt_nohop.no_hop = true;
    opt_nohop.force_provision = true;
    ProvisioningContext ctx;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(opt_nohop, ctx, plan, err));
    CHECK_FALSE(plan.child_required);

    Options opt_forcehop;
    opt_forcehop.command = "monitor";
    opt_forcehop.force_hop = true;
    opt_forcehop.no_provision = true;
    REQUIRE(EvaluateTrustPlan(opt_forcehop, ctx, plan, err));
    CHECK(plan.child_required);

    Options opt_worker;
    opt_worker.command = "monitor";
    opt_worker.worker = true;
    opt_worker.force_provision = true;
    REQUIRE(EvaluateTrustPlan(opt_worker, ctx, plan, err));
    CHECK_FALSE(plan.child_required);
  }
}

TEST_CASE("Command options and worker requirements match each subcommand") {
  using esptool::cli::CommandNeedsWorker;

  const Options mp = MustParse({
      L"match-pattern",
      L"--pattern",
      L"*\\cmd.exe",
      L"--input",
      L"C:\\Windows\\System32\\CMD.EXE",
      L"--ignore-case",
      L"--json",
  });
  CHECK(mp.command == "match-pattern");
  CHECK(mp.pattern_set);
  CHECK(mp.input_set);
  CHECK(mp.pattern == "*\\cmd.exe");
  CHECK(mp.pattern_input == "C:\\Windows\\System32\\CMD.EXE");
  CHECK(mp.ignore_case);
  CHECK_FALSE(CommandNeedsWorker(mp));

  const Options q = MustParse({
      L"queues",
      L"--clear-queue",
      L"--mvi-guid={4d564900-2222-3333-4444-555555555555}",
      L"--state-callback=50:1",
  });
  CHECK(q.command == "queues");
  CHECK(q.clear_queue);
  CHECK(q.mvi_guid_requested);
  CHECK(q.mvi_guid == "{4d564900-2222-3333-4444-555555555555}");
  CHECK(q.state_callback == "50:1");
  CHECK(CommandNeedsWorker(q));

  // Bare --mvi-guid flag (e.g. `trust --mvi-guid --no-provision`) does not consume `--no-provision`!
  const Options bare_mvi =
      MustParse({L"trust", L"--mvi-guid", L"--no-provision"});
  CHECK(bare_mvi.command == "trust");
  CHECK(bare_mvi.mvi_guid_requested);
  CHECK(bare_mvi.mvi_guid.empty());
  CHECK(bare_mvi.no_provision);

  // Non-0x4D564900 GUID passed to --mvi-guid is rejected fail-closed!
  MustReject({L"trust", L"--mvi-guid={11111111-2222-3333-4444-555555555555}"},
             "--mvi-guid requires ClientGuid.Data1 == 0x4D564900 (got 0x11111111)");

  // --collection-lifetime sets collection_lifetime_set, --no-elevate, --worker-stage, and --ifeo-tag:
  const Options p4 = MustParse({
      L"collections",
      L"--collection-lifetime=3",
      L"--no-elevate",
      L"--worker-stage=stage2",
      L"--ifeo-tag=esptool_ut.exe:clear",
  });
  CHECK(p4.collection_lifetime == 3);
  CHECK(p4.collection_lifetime_set);
  CHECK(p4.no_elevate);
  CHECK(p4.worker);
  CHECK(p4.worker_stage == "stage2");
  CHECK(p4.ifeo_tag == "esptool_ut.exe:clear");

  // Retail (!testsigning) MVI XOR Permissions==2 gate:
  {
    using esptool::cli::EvaluateTrustPlan;
    using esptool::cli::ProvisioningContext;
    using esptool::cli::TrustPlan;
    using esptool::cli::ValidateRetailMviGate;

    ProvisioningContext retail_ctx;
    retail_ctx.test_signing = false;
    retail_ctx.is_ppl = false;
    retail_ctx.probe_ok = true;

    Options bad_mvi =
        MustParse({L"connect", L"--mvi-guid", L"--permission", L"monitoring"});
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(bad_mvi, retail_ctx, plan, err));
    CHECK_FALSE(ValidateRetailMviGate(bad_mvi, retail_ctx, plan, err));
    CHECK(err.find("0x4D564900") != std::string::npos);

    Options ok_mvi =
        MustParse({L"connect", L"--mvi-guid", L"--permission", L"full"});
    REQUIRE(EvaluateTrustPlan(ok_mvi, retail_ctx, plan, err));
    CHECK(ValidateRetailMviGate(ok_mvi, retail_ctx, plan, err));

    // Default AM-PPL (effective_perm == 2 without explicit --permission) on !testsigning:
    ProvisioningContext retail_ppl_ctx;
    retail_ppl_ctx.test_signing = false;
    retail_ppl_ctx.is_ppl = true;
    retail_ppl_ctx.probe_ok = true;

    Options ppl_default = MustParse({L"connect"});
    REQUIRE(EvaluateTrustPlan(ppl_default, retail_ppl_ctx, plan, err));
    CHECK_FALSE(ValidateRetailMviGate(ppl_default, retail_ppl_ctx, plan, err));

    Options ppl_with_mvi = MustParse({L"connect", L"--mvi-guid"});
    REQUIRE(EvaluateTrustPlan(ppl_with_mvi, retail_ppl_ctx, plan, err));
    CHECK(ValidateRetailMviGate(ppl_with_mvi, retail_ppl_ctx, plan, err));

    // XML <client guid="..."/> MVI vs non-MVI checks:
    esptool::esp::Guid xml_mvi{};
    xml_mvi.data1 = esptool::ppl::kMviClientGuidData1;
    esptool::esp::Guid xml_non_mvi{};
    xml_non_mvi.data1 = 0x11223344u;

    Options rules_opt = MustParse({L"rules", L"--rules", L"sample.xml"});
    REQUIRE(EvaluateTrustPlan(rules_opt, retail_ppl_ctx, plan, err));
    CHECK(ValidateRetailMviGate(rules_opt, retail_ppl_ctx, plan, err, &xml_mvi));
    CHECK_FALSE(
        ValidateRetailMviGate(rules_opt, retail_ppl_ctx, plan, err, &xml_non_mvi));

    REQUIRE(EvaluateTrustPlan(rules_opt, retail_ctx, plan, err));
    CHECK_FALSE(
        ValidateRetailMviGate(rules_opt, retail_ctx, plan, err, &xml_mvi));
    CHECK(ValidateRetailMviGate(rules_opt, retail_ctx, plan, err, &xml_non_mvi));
  }

  const Options caps = MustParse({L"capabilities", L"--event=ProcessCreate"});
  CHECK(caps.command == "capabilities");
  CHECK(caps.event_filter == "ProcessCreate");
  CHECK(CommandNeedsWorker(caps));

  const Options cls = MustParse({L"clients", L"--connected", L"--descriptor"});
  CHECK(cls.connected);
  CHECK(cls.descriptor);
  CHECK(CommandNeedsWorker(cls));

  const Options rem = MustParse({L"remove-rules", L"--lifetime=2", L"--all-client"});
  CHECK(rem.lifetime_set);
  CHECK(rem.collection_lifetime == 2);
  CHECK(rem.all_client);

  const Options ctx_custom = MustParse({
      L"refs", L"filestream", L"--path", L"C:\\temp\\sample.dat",
      L"--context-set", L"--context-key", L"1", L"--context-value",
      L"0x57455350", L"--context-lifetime", L"boot-session",
  });
  CHECK(ctx_custom.context_set);
  CHECK(ctx_custom.context_key == "1");
  CHECK(ctx_custom.context_value == "0x57455350");
  CHECK(ctx_custom.context_lifetime == "boot-session");

  const Options mon_zero =
      MustParse({L"monitor", L"--rules", L"r.xml", L"--expect-zero"});
  CHECK(mon_zero.expect_zero);
  CHECK_FALSE(mon_zero.allow_zero);

  MustReject({L"monitor", L"--expect-zero", L"--allow-zero"},
             "cannot specify both --expect-zero and --allow-zero");
  MustReject({L"refs", L"file", L"--context-set", L"--context-remove"},
             "cannot specify both --context-set and --context-remove");
}

TEST_CASE("Option parsing and help cover context, collection, queue and IPC flags") {
  // context value types (string, binary, int), ops, and transforms
  {
    const Options str_ctx = MustParse({
        L"context",
        L"--context-key",
        L"7",
        L"--context-value-type",
        L"string",
        L"--context-value",
        L"hello world",
        L"--context-op",
        L"create-if-not-found",
        L"--context-lifetime",
        L"boot-session",
    });
    CHECK(str_ctx.context_key == "7");
    CHECK(str_ctx.context_value_type == "string");
    CHECK(str_ctx.context_value == "hello world");
    CHECK(str_ctx.context_op == "create-if-not-found");
    CHECK(str_ctx.context_lifetime == "boot-session");

    const Options bin_ctx = MustParse({
        L"context",
        L"--context-key=9",
        L"--context-value-type=binary",
        L"--context-value=de ad be ef",
        L"--context-op=create",
    });
    CHECK(bin_ctx.context_value_type == "binary");
    CHECK(bin_ctx.context_value == "de ad be ef");

    const Options mod_ctx = MustParse({
        L"context",
        L"--context-key=3",
        L"--context-op=modify",
        L"--context-transform=div",
        L"--context-value=5",
    });
    CHECK(mod_ctx.context_op == "modify");
    CHECK(mod_ctx.context_transform == "div");
    CHECK(mod_ctx.context_value == "5");

    MustReject({L"context", L"--context-value-type", L"float"},
               "invalid value for --context-value-type: float");
    MustReject({L"context", L"--context-op", L"upsert"},
               "invalid value for --context-op: upsert");
    MustReject({L"context", L"--context-transform", L"pow"},
               "invalid value for --context-transform: pow");
    MustReject({L"context", L"--context-value-type", L"binary",
                L"--context-value", L"abc"},
               "invalid value for --context-value: abc");
  }

  // collection flags (string flags, no-pattern-match, case-sensitive, repeatable add/remove)
  {
    const Options col = MustParse({
        L"collections",
        L"--type",
        L"1",
        L"--collection-lifetime",
        L"2",
        L"--collection-string-flags",
        L"1",
        L"--no-pattern-match",
        L"--case-sensitive",
        L"--collection-add",
        L"-42",
        L"--collection-add=100",
        L"--collection-remove",
        L"-1",
        L"--replace-all",
    });
    CHECK(col.collection_type == 1u);
    CHECK(col.collection_lifetime == 2u);
    CHECK(col.collection_string_flags == 1u);
    CHECK(col.collection_string_flags_set);
    CHECK(col.no_pattern_match);
    CHECK(col.case_sensitive);
    CHECK(col.replace_all);
    REQUIRE(col.collection_add.size() == 2);
    CHECK(col.collection_add[0] == "-42");
    CHECK(col.collection_add[1] == "100");
    REQUIRE(col.collection_remove.size() == 1);
    CHECK(col.collection_remove[0] == "-1");

    MustReject({L"collections", L"--collection-string-flags", L"4"},
               "invalid value for --collection-string-flags: 4");
  }

  // queue tuning flags (--queue-guid, --max-workers, --queue-buffers)
  {
    const Options q = MustParse({
        L"monitor",
        L"--rules",
        L"r.xml",
        L"--queue-guid",
        L"{11223344-5566-7788-99AA-BBCCDDEEFF00}",
        L"--max-workers",
        L"4",
        L"--queue-buffers",
        L"8",
    });
    CHECK(q.queue_guid == "{11223344-5566-7788-99AA-BBCCDDEEFF00}");
    CHECK(q.max_workers == 4u);
    CHECK(q.max_workers_set);
    CHECK(q.queue_buffers == 8u);
    CHECK(q.queue_buffers_set);

    MustReject({L"monitor", L"--queue-buffers", L"0"},
               "invalid value for --queue-buffers: 0");
  }

  // Usage() lists all 25 ipc subcommands including enable-rule, disable-rule, delete-rule
  {
    const std::string usage = esptool::cli::Usage();
    const std::size_t ipc_pos = usage.find("ipc <subcmd>");
    REQUIRE(ipc_pos != std::string::npos);
    const std::string ipc_block = usage.substr(ipc_pos, 400);
    CHECK(ipc_block.find("enable-rule") != std::string::npos);
    CHECK(ipc_block.find("disable-rule") != std::string::npos);
    CHECK(ipc_block.find("delete-rule") != std::string::npos);
    // Usage() documents --raw-exit.
    CHECK(usage.find("--raw-exit") != std::string::npos);
  }
}

TEST_CASE("Boolean values, attribute removal and retail MVI permission checks affect the trust plan") {
  using esptool::cli::EvaluateTrustPlan;
  using esptool::cli::ProvisioningContext;
  using esptool::cli::TrustPlan;
  using esptool::cli::ValidateRetailMviGate;

  // explicit =false/=0 disables bool flags; =true/=1 enables; invalid rejected.
  {
    const Options f1 =
        MustParse({L"status", L"--json=false", L"--iocp=0", L"--worker=false"});
    CHECK_FALSE(f1.json);
    CHECK_FALSE(f1.iocp);
    CHECK_FALSE(f1.worker);

    const Options t1 = MustParse({L"status", L"--json=true", L"--iocp=1"});
    CHECK(t1.json);
    CHECK(t1.iocp);

    const Options override_off = MustParse({L"status", L"--json", L"--json=0"});
    CHECK_FALSE(override_off.json);

    MustReject({L"status", L"--json=bogus"}, "invalid value for --json: bogus");
    MustReject({L"monitor", L"--iocp=no"}, "invalid value for --iocp: no");
    MustReject({L"status", L"-v=maybe"}, "invalid value for -v: maybe");
    MustReject({L"status", L"--worker=2"}, "invalid value for --worker: 2");
  }

  // --force-provision --permission none is contradictory and rejected.
  MustReject({L"connect", L"--force-provision", L"--permission", L"none"},
             "cannot specify both --force-provision and --permission none");

  // --clear-attribute forces child_required and re-stamps when paired with --permission.
  {
    Options clear_only = MustParse({L"connect", L"--clear-attribute"});
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(clear_only, ctx, plan, err));
    CHECK(plan.child_required);

    Options clear_and_stamp = MustParse(
        {L"connect", L"--clear-attribute", L"--permission", L"full"});
    ProvisioningContext retail_existing;
    retail_existing.test_signing = false;
    retail_existing.is_ppl = false;
    retail_existing.attribute_present = true;
    retail_existing.attribute_permission = esptool::ppl::kWespPermissionFull;
    REQUIRE(EvaluateTrustPlan(clear_and_stamp, retail_existing, plan, err));
    CHECK(plan.stamp_needed);
    CHECK(plan.child_required);
  }

  // Retail MVI gate sees inherited attribute_permission==2 under --permission none.
  {
    ProvisioningContext retail_has_full;
    retail_has_full.test_signing = false;
    retail_has_full.is_ppl = false;
    retail_has_full.attribute_present = true;
    retail_has_full.attribute_permission = esptool::ppl::kWespPermissionFull;
    retail_has_full.probe_ok = true;

    Options none_no_mvi = MustParse({L"connect", L"--permission", L"none"});
    TrustPlan plan;
    std::string err;
    REQUIRE(EvaluateTrustPlan(none_no_mvi, retail_has_full, plan, err));
    CHECK_FALSE(ValidateRetailMviGate(none_no_mvi, retail_has_full, plan, err));

    Options none_with_mvi =
        MustParse({L"connect", L"--permission", L"none", L"--mvi-guid"});
    REQUIRE(EvaluateTrustPlan(none_with_mvi, retail_has_full, plan, err));
    CHECK(ValidateRetailMviGate(none_with_mvi, retail_has_full, plan, err));
  }
}

TEST_CASE("Error output mode respects value positions and explicit no-provision preserves state") {
  WideArgv literal({L"match-pattern", L"--input", L"--json", L"--unknown"});
  CHECK_FALSE(esptool::cli::WantsJson(literal.argc(), literal.argv()));
  WideArgv actual({L"match-pattern", L"--input", L"--", L"--unknown", L"--json"});
  CHECK(esptool::cli::WantsJson(actual.argc(), actual.argv()));
  auto opt = MustParse({L"monitor", L"--no-provision"});
  esptool::cli::ProvisioningContext ctx;
  ctx.test_signing = true;
  ctx.attribute_present = true;
  esptool::cli::TrustPlan plan;
  std::string error;
  REQUIRE(esptool::cli::EvaluateTrustPlan(opt, ctx, plan, error));
  CHECK_FALSE(plan.clean_needed);
  CHECK_FALSE(plan.stamp_needed);
}
