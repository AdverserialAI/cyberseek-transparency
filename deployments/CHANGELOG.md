# Deployment changelog

One section per release directory, newest first. The heading must be exactly
`## <directory name>`; `tools/validate_deployments.py` checks that it exists.

Each entry states: date of rollout, what changed and why, the new compose hash
and COMPOSE_DIGEST, whether MRTD/RTMR0-2 or the OS image changed, and which
keys rotated. A release that is rolled out but has not been verified live yet
carries a `Status:` line saying so, and its `policy.json` is marked pending
(see `README.md` in this directory). A pending release that was overtaken
before it ever answered carries `- Status: SUPERSEDED BEFORE IT EVER SERVED`
instead; its directory stays as published and is never completed.

<!-- Add new releases directly below this line. -->

## v0.1.0-rc.33-os-0.6.7
- Rolled out: 2026-12-24 about 17:00 UTC
- Changes: The hosting provider (Phala) moved the VM to OS image dstack-0.6.7 on 2026-12-24 between about 16:00 and 17:30 UTC; the host node also reports version 0.6.7. os_image_hash, RTMR1 and RTMR2 changed with the image; os_image_hash e6cd2f2d...7ca5 is the value printed in the public Dstack-TEE/dstack mkosi-os-v0.6.7 release notes. MRTD, RTMR0, the compose and all enclave keys are unchanged. From the upgrade until the new policy was published on 2026-12-25, verifying clients rejected the endpoint and this history recorded FAIL (policy.os_image_hash, policy.rtmr1, policy.rtmr2). Earlier the same day, 05:25 to 13:13 UTC, GPU evidence was stale because the NVIDIA attestation API key had expired; it was replaced by re-sealing the operator variables, with no change to the measured configuration.
- Proxy: v0.1.0-rc.33
- compose_hash: 697752049376de7693ee941e147a0224a70449ba5d44e0c2728d6709265dcff7
- COMPOSE_DIGEST: sha256:6d4c5b7bc16753dc7daec6af6c44aee5b8d9a854c70a660f2efb77a3ed268093
- OS image: dstack-0.6.7, os_image_hash e6cd2f2dad00b90830f6e4b647d98056e580590adbf70b3449830c6e69de7ca5
- MRTD, RTMR0-2: see policy.json
- GPU policy (requirements.gpu_policy in the measured manifest): {"attest_gpu":false}, gpu_policy_hash 930188e08f58d0c555acff500a40be79c1f7e1d9ae23d26d901486cc9cc1a77d. GPU attestation by the OS is DISABLED by this policy
- Images: ghcr.io/adverserialai/attest-proxy@sha256:5a41bcfb6d7f4f3d3df53ad5ac39a45d1d32a6db206e35c0380b81d56404824b, ghcr.io/adverserialai/gpu-evidence-collector@sha256:88484069fde3c53f054b7d02645ab075166a24c0a43c2006723f148941967f06, vllm/vllm-openai@sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3, ghcr.io/adverserialai/model-measurer@sha256:5f5f0653a7f75a1414a68a0e063ba7fb628f225cfb81e3a21512c206c7f4ad82, lmsysorg/sglang@sha256:b4f09a2ccbcfcc262d49600c3cd7f8581a793ea7d104947257b6a95500953b90
- Operator-supplied variables (allowed_envs): CLOUDFLARE_API_TOKEN, HF_TOKEN, METER_INGRESS_SHARED_SECRET, NV_ATTESTATION_SERVICE_KEY
- First history entry under this release: TO BE FILLED IN

## v0.1.0-rc.33-reboot-safe
- Rolled out: 2026-12-12 05:56 UTC
- Changes: The compose's start-up container (inference-auth-init) now keeps an existing proxy-to-inference token instead of writing a new one at every boot. After a plain reboot by the hosting provider on 2026-12-12 (the VM had been stopped over a billing default), the proxy and the inference server held different tokens and every inference request failed with HTTP 401 while attestation still passed; the service answered again at 07:48 UTC. Nothing else changed: same proxy image, OS image, enclave keys and TLS key.
- Proxy: v0.1.0-rc.33
- compose_hash: 697752049376de7693ee941e147a0224a70449ba5d44e0c2728d6709265dcff7
- COMPOSE_DIGEST: sha256:6d4c5b7bc16753dc7daec6af6c44aee5b8d9a854c70a660f2efb77a3ed268093
- OS image: dstack-0.6.5, os_image_hash 4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623
- MRTD, RTMR0-2: see policy.json
- GPU policy (requirements.gpu_policy in the measured manifest): {"attest_gpu":false}, gpu_policy_hash 930188e08f58d0c555acff500a40be79c1f7e1d9ae23d26d901486cc9cc1a77d. GPU attestation by the OS is DISABLED by this policy
- Images: ghcr.io/adverserialai/attest-proxy@sha256:5a41bcfb6d7f4f3d3df53ad5ac39a45d1d32a6db206e35c0380b81d56404824b, ghcr.io/adverserialai/gpu-evidence-collector@sha256:88484069fde3c53f054b7d02645ab075166a24c0a43c2006723f148941967f06, vllm/vllm-openai@sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3, ghcr.io/adverserialai/model-measurer@sha256:5f5f0653a7f75a1414a68a0e063ba7fb628f225cfb81e3a21512c206c7f4ad82, lmsysorg/sglang@sha256:b4f09a2ccbcfcc262d49600c3cd7f8581a793ea7d104947257b6a95500953b90
- Operator-supplied variables (allowed_envs): CLOUDFLARE_API_TOKEN, HF_TOKEN, METER_INGRESS_SHARED_SECRET, NV_ATTESTATION_SERVICE_KEY
- First history entry under this release: TO BE FILLED IN

## v0.1.0-rc.33-os-0.6.5
- Status: VERIFIED LIVE. Policy completed on 2026-11-24 from the first live attestation this repository verified (fetched 19:13 UTC; published as pending before that). Against the completed policy the verifier printed PASS at 19:19 UTC, with the one warning gpu.os_attestation
- Rolled out: 2026-11-24 (OS image replaced about 14:00 UTC, proxy up 14:47 UTC)
- Changes: The hosting provider (Phala) replaced the OS image on 2026-11-24 at about 14:00 UTC: dstack-nvidia-0.5.15, on which one of the eight GPUs failed to initialise at every boot (NVIDIA driver 595.58.03), gave way to dstack-0.6.5 (one image, NVIDIA driver 595.91.07, no separate nvidia variant). The provider also changed two fields of the measured manifest: manifest_version 2 became "3" (a string), and "requirements":{"gpu_policy":{"attest_gpu":false}} was added. The docker compose text, the pre-launch script, the image digests and the operator-supplied variables are byte-identical to v0.1.0-rc.33, which this release supersedes and which never served a request. Why attest_gpu is false: dstack 0.6.x by default attests the GPUs at boot and requires each GPU's Confidential Computing mode to be on before it releases the VM's keys. Systems with eight H200 GPUs run in NVIDIA's multi-GPU Protected PCIe mode, in which the per-GPU Confidential Computing status reads off; the check in 0.6.5 does not recognise that mode and refuses to boot, so the provider switched the check off and says it will add support and tell us when the flag can be removed. Consequence: the protection is the same as on dstack 0.5.x, which never had this check, but nothing in the measured boot chain currently verifies the GPUs' protected mode. The opt-out is public: it is in the measured app-compose.json and in the RTMR3 event gpu-policy-hash, and there is no gpu-attestation event. The verifier reports it on every run as WARN gpu.os_attestation. Proxy v0.1.0-rc.33 came up at 14:47 UTC with keys generated inside the VM; the model was ready at 15:01 UTC; the VM was restarted once more at 15:39 UTC to replace one sealed variable (the key for NVIDIA's attestation service was not entitled, so the GPU evidence was stale), with the same configuration and compose hash.
- Proxy: v0.1.0-rc.33
- compose_hash: 9c78bf82dfad3a133838f2ac87406b3fe1c9d875d8a4d5fbe04e9f34d7d3b820
- COMPOSE_DIGEST: sha256:96ba75d8d59d93069da02661e2e6078f82b4cd7d2745a5b8b528057809831da4
- OS image: dstack-0.6.5, os_image_hash 4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623
- MRTD, RTMR0-2: see policy.json. Taken from the hardware-signed quote of 2026-11-24 19:13 UTC and compared before they were written down. MRTD equals the value printed on the image's release page (Dstack-TEE/dstack, mkosi-os-v0.6.5). All four equal what the vendor's dstack-mr tool, built from the tag mkosi-os-v0.6.5 (commit 350a0a73), computes from the downloaded dstack-0.6.5.tar.gz (SHA-256 f33965e0...6016, the digest on the release page) for this VM configuration: cpu_count 128, memory_size 1649267441664 (1536 GiB), num_gpus 8, num_nvswitches 4, pci_hole64_size 1125899906842624 (1 PiB), qemu_version 10.0.2, hugepages false, hotplug_off true, host_share_mode vhd; `dstack-mr diagnose` reports MRTD, RTMR0 (all 13 events), RTMR1 and RTMR2 as MATCH. Honest limit of that comparison: the hosting provider does not publish the VM configuration (the attestation carries no vm_config). CPUs, memory, GPUs and NVSwitches were read from the VM description and its boot log; the QEMU version, the PCI hole size and the share mode were found by trying the tool's options until the ACPI events of RTMR0 matched, so for those three the match shows that such a configuration exists, not that the provider confirmed it. MRTD, RTMR1, RTMR2 and the ten non-ACPI events of RTMR0 do not depend on them. The same four values are in the provider's API view of the VM and in the signed client policy (policies/production.json, Rekor log index 4085227850)
- Pins added with the measurements: TLS key sha256:sG2necy2fO2FF9K6Uivb7mEp43Arjd9q4X5yR-Ac2rI, receipt key lsfakkya9o5p_e92fa8iLOZekwqsZzTJFwG839GXnLQ, model manifest digest sha256:bd18db14b7f1e98b93401d194d62c7e3b6282c7751ae1a9d523079b03e84c90e (the last is reported by the proxy, not measured by hardware). The keys were generated in the VM at first boot
- Service since the last restart: proxy up 2026-11-24 18:28 UTC, model ready 18:42 UTC (from /statusz, which is unauthenticated), same compose hash
- GPU policy (requirements.gpu_policy in the measured manifest): {"attest_gpu":false}, gpu_policy_hash 930188e08f58d0c555acff500a40be79c1f7e1d9ae23d26d901486cc9cc1a77d. GPU attestation by the OS is DISABLED by this policy
- Images: ghcr.io/adverserialai/attest-proxy@sha256:5a41bcfb6d7f4f3d3df53ad5ac39a45d1d32a6db206e35c0380b81d56404824b, ghcr.io/adverserialai/gpu-evidence-collector@sha256:88484069fde3c53f054b7d02645ab075166a24c0a43c2006723f148941967f06, vllm/vllm-openai@sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3, ghcr.io/adverserialai/model-measurer@sha256:5f5f0653a7f75a1414a68a0e063ba7fb628f225cfb81e3a21512c206c7f4ad82, lmsysorg/sglang@sha256:b4f09a2ccbcfcc262d49600c3cd7f8581a793ea7d104947257b6a95500953b90
- Operator-supplied variables (allowed_envs): CLOUDFLARE_API_TOKEN, HF_TOKEN, METER_INGRESS_SHARED_SECRET, NV_ATTESTATION_SERVICE_KEY
- First history entry under this release: seq 0, PASS, recorded 2026-11-24 19:22:37 UTC (history head a1441df2...b74b), warnings: gpu.os_attestation. It is also the first entry of the history

## v0.1.0-rc.33
- Status: SUPERSEDED BEFORE IT EVER SERVED (2026-11-24): the provider replaced the OS image. This configuration never answered a request: on dstack-nvidia-0.5.15 one of the eight GPUs failed to initialise at every boot (NVIDIA driver 595.58.03), and at about 14:00 UTC the hosting provider moved the VM to dstack-0.6.5, which changes the OS image hash and the compose hash. Replaced by v0.1.0-rc.33-os-0.6.5. The directory is kept exactly as published; its policy.json stays marked pending and will never be completed, so no measurements, TLS pin or receipt key exist for it and no history entry will ever name it
- Rolled out: 2026-11-24
- Changes: First release published in this repository, and the first with keys generated inside the VM. attest-proxy v0.1.0-rc.33 generates its signing and HPKE keys in the VM and refuses to start if the operator supplies one (in the proxy source since v0.1.0-rc.31; rc.31 and rc.32 were never deployed, rc.33 is the first one rolled out). The compose holds no literal secrets, only four ${NAME} references, and the model server sits on an internal network behind the proxy. It was rolled out together with the hosting provider's KMS and OS image migration; previous releases (up to v0.1.0-rc.30) are not published here because their compose contained secrets.
- Proxy: v0.1.0-rc.33
- compose_hash: 275c6e538a381def20642459b5f5b37f5684d50b877604ee593c449ae51b1a1d
- COMPOSE_DIGEST: sha256:96ba75d8d59d93069da02661e2e6078f82b4cd7d2745a5b8b528057809831da4
- OS image: dstack-nvidia-0.5.15, os_image_hash 3bb7d262416f47db06855d7b7cf7d380538747206014b3c0adcddfef9b7c4ef2
- MRTD, RTMR0-2: never observed (no attestation of this configuration exists)
- Images: ghcr.io/adverserialai/attest-proxy@sha256:5a41bcfb6d7f4f3d3df53ad5ac39a45d1d32a6db206e35c0380b81d56404824b, ghcr.io/adverserialai/gpu-evidence-collector@sha256:88484069fde3c53f054b7d02645ab075166a24c0a43c2006723f148941967f06, vllm/vllm-openai@sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3, ghcr.io/adverserialai/model-measurer@sha256:5f5f0653a7f75a1414a68a0e063ba7fb628f225cfb81e3a21512c206c7f4ad82, lmsysorg/sglang@sha256:b4f09a2ccbcfcc262d49600c3cd7f8581a793ea7d104947257b6a95500953b90
- Operator-supplied variables (allowed_envs): CLOUDFLARE_API_TOKEN, HF_TOKEN, METER_INGRESS_SHARED_SECRET, NV_ATTESTATION_SERVICE_KEY
- First history entry under this release: none, and there will be none
