/*
   myc2 / "systemd-netd" multi-architecture Linux bot kit
   Seen 2026-12-30 on an internet-facing honeypot, delivered through Apache CVE-2021-42013
   from hxxp://175.100.42.26:8080/api/v1/loader.sh
   Write-up: https://github.com/Pelos747/honeypot-notes/blob/main/notes/2026-12-30-apache-cve-2021-42013-netd-loader.md
   Some Go watchdog builds are regenerated on every download (new hash each time), so these rules match on
   strings instead of hashes.
   Author: Pelos747 · License: CC0 1.0
*/

rule MYC2_Netd_Loader_Script
{
    meta:
        description = "Shell loader of the myc2 'systemd-netd' bot kit (multi-arch installer with persistence and LD_PRELOAD)"
        author = "Pelos747"
        date = "2026-12-31"
        reference = "https://github.com/Pelos747/honeypot-notes"
        hash = "a21b7cc7e351cf1396f492d2647bdd7d2ea30e098ae42b969cf26a12ddc75342"
        license = "CC0-1.0"
        yarahub_uuid = "ff27c3b9-88b7-4824-9ef6-171863df6a0b"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        yarahub_reference_md5 = "cf028e026a94459eb7d1c2334cbdc085"
    strings:
        $s1 = "MYC2_PRELOAD_MARKER" ascii
        $s2 = "/tmp/.netd-loader.lock" ascii
        $s3 = "myc2-agent-linux-" ascii
        $s4 = "myc2-watchdog-linux-" ascii
        $s5 = "systemd-netd.service" ascii
        $s6 = "libsystemd-netd.so" ascii
        $s7 = "/api/v1/beacon" ascii
        $s8 = "kill_competitors" ascii
    condition:
        filesize < 500KB and 4 of them
}

rule MYC2_Netd_Agent_C
{
    meta:
        description = "Small C builds of the myc2 'systemd-netd' agent, killer and LD_PRELOAD library"
        author = "Pelos747"
        date = "2026-12-31"
        reference = "https://github.com/Pelos747/honeypot-notes"
        hash = "9f0e66a17d5da0b7a1ec6e2f447c9d8d6bcd296b84ffbec419b6c2dfe7fd64e2"
        license = "CC0-1.0"
        yarahub_uuid = "9027a037-f7ea-42d5-a3b0-139345bfe5cf"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        yarahub_reference_md5 = "60f65b5093fcc0952181d3c935787dae"
    strings:
        $name = "systemd-netd" ascii
        $s1 = "MYC2_PRELOAD_MARKER" ascii
        $s2 = "agent-c: no beacon URL configured" ascii
        $s3 = "loader_killer" ascii
        $s4 = "loader_watch_interval_sec" ascii
        $s5 = "respawn_rescan_ms" ascii
        $s6 = "/tmp/.systemd-netd-%s.lock" ascii
        $s7 = "netd-ctl.log" ascii
        $s8 = "beacon body full, %d oldest result(s) dropped" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and $name and 1 of ($s*)
}

rule MYC2_Netd_Agent_Go
{
    meta:
        description = "Go build of the myc2 'systemd-netd' agent (beacon client, loader killer, LD_PRELOAD installer, DDoS floods)"
        author = "Pelos747"
        date = "2026-12-31"
        reference = "https://github.com/Pelos747/honeypot-notes"
        hash = "0122aae8a3f6ac264a268c15f4e60c07118eee26fb6891cef6f681d5f4e7a238"
        license = "CC0-1.0"
        yarahub_uuid = "15317f60-42e4-4486-b2b1-82c83393ea8a"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        yarahub_reference_md5 = "6532c24961098bf91afe10ed5b833dde"
    strings:
        $s1 = "LoaderKillerTick" ascii
        $s2 = "LoaderKillerLoop" ascii
        $s3 = "loaderWhitelist" ascii
        $s4 = "/etc/systemd-netd/ca.pem" ascii
        $s5 = "/etc/systemd-netd/agent.json" ascii
        $s6 = "/etc/systemd-netd/agent-key.pem" ascii
        $s7 = "protocol.BeaconRequest" ascii
        $s8 = "agent.LoaderWatchConfig" ascii
    condition:
        uint32(0) == 0x464c457f and 3 of them
}

rule MYC2_Netd_Watchdog_Go
{
    meta:
        description = "Go watchdog of the myc2 'systemd-netd' kit (re-downloads the loader when the agent dies)"
        author = "Pelos747"
        date = "2026-12-31"
        reference = "https://github.com/Pelos747/honeypot-notes"
        hash = "0002503e8996ed4ec2bcf96c9595cbe7388e69e7de46607ce8971f79b79619df"
        license = "CC0-1.0"
        yarahub_uuid = "a1c71884-a45d-41cc-9a01-b85a7ab359f6"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        yarahub_reference_md5 = "e493552df0c480601f1e4d9a79b4420e"
    strings:
        $s1 = "netd/cmd/watchdog" ascii
        $s2 = "main.agentPidfile" ascii
        $s3 = "/.netd-wd.pid" ascii
        $s4 = "watchdog pidfile (default:" ascii
        $s5 = "-bin is required" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of them
}
