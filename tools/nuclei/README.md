# Nuclei Image Rebuild Procedure

`orionweave/nuclei:3.11.1` is built locally with a provisional Docker image ID
(`.Id`), which is not reproducible across machines. Because `engine/controller.go`
verifies the runtime `.Id` against `tools/nuclei/manifest.yaml` and fails closed
on mismatch, follow these steps whenever `Dockerfile`, `curate_templates.py`,
`.nuclei-ignore`, or the pinned template commit changes:

1. Build the image:
   ```sh
   docker build -t orionweave/nuclei:3.11.1 tools/nuclei
   ```
   Check the printed `curated_kept` and `drop[...]` counts against
   `tools/nuclei/curation_baseline.json`. Update the baseline deliberately if a
   pinned template release shifts counts.

2. Inspect the new local image ID (`.Id`):
   ```sh
   docker image inspect --format "{{.Id}}" orionweave/nuclei:3.11.1
   ```

3. Update `image_id` (and provisional `image_digest` until CI publishes a
   registry `RepoDigest`) in `tools/nuclei/manifest.yaml` as its own commit so
   history shows why the ID changed.

4. Audit the **final** image template tree (not the builder stage):
   Extract `/home/orion/nuclei-templates` from a container created from the
   final image and run:
   ```sh
   python3 tools/nuclei/curate_templates.py \
     --audit-dir /templates \
     --verify-sha256 /templates/sha256sums.txt
   ```
   Require `audit_violations=0`.

5. Run the offline read-only validation check:
   ```sh
   docker run --rm --network=none --read-only --tmpfs /tmp \
     orionweave/nuclei:3.11.1 \
     -type=http \
     -exclude-type=code,dns,file,headless,javascript,ssl,tcp,websocket,whois,workflow \
     -tags=cve,misconfig,exposure,tech \
     -exclude-tags=dos,fuzz,intrusive \
     -severity=info,low,medium,high,critical \
     -ni -duc -validate
   ```
   Require exit code `0` and `[INF] All templates validated successfully`.
