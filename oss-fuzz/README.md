# OSS-Fuzz project files

Draft files for enrolling this workspace in [OSS-Fuzz](https://google.github.io/oss-fuzz/).
Nothing here has been submitted. To submit, copy `project.yaml`, `Dockerfile` and `build.sh`
into a new `projects/rtc/` directory of a fork of `google/oss-fuzz`, fill in `primary_contact`
in `project.yaml` and open the pull request.

`build.sh` builds every cargo-fuzz crate (each `rtc-*/fuzz`) with `cargo fuzz build -O`, copies
each target to `$OUT` as `<crate>_<target>` and zips the checked-in seeds
(`rtc-*/fuzz/seeds/<target>`) as that target's seed corpus. Debug assertions stay on so that
`debug_assert!` and overflow checks are fuzzed too.

To try it locally with the OSS-Fuzz helper (from a checkout of `google/oss-fuzz` that has this
project copied in):

    python infra/helper.py build_fuzzers rtc
    python infra/helper.py run_fuzzer rtc rtp_<target>

The nightly workflow (`.github/workflows/nightly.yml`) fuzzes the same crates in CI.
