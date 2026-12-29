# Harness Suite

Host-side functional suite for running real coding harnesses against a fixed,
offline mock model API. The engine, dimensions and assertions live in `runner/`;
adapter manifests live in `adapters/`.

## Run

```sh
# Run one or more registered adapters on the host.
bash tools/run-all.sh fake dsh
```

The fake adapter is the engine self-test. Real adapters need their CLI binary in
the directory named by `HARNESS_CLI_DIR`:

```sh
HARNESS_CLI_DIR=/path/to/cli/bin \
  bash tools/run-all.sh fake dsh
```

## DSH adapter

`adapters/dsh/adapter.json` runs DeepSeek Harness `0.3.0-rc.4` in its official
`headless` profile. The mock model server is loopback-only and no provider
account is used. The adapter:

- points the DeepSeek provider at `{mock_url}`;
- disables the session-title model request through the adapter-owned patch in
  `no-session-title.yml`, so dimensions see only the task request;
- maps the suite's abstract tools to DSH's `write`, `read`, `edit` and `bash`
  tools, including DSH's required `file_path` and `description` arguments;
- sets `DSH_PERMISSION_MODE=danger-full-access` because StarryOS does not
  support DSH's sandbox, and the suite runs in an isolated work directory with a
  loopback-only model endpoint.

The DSH package requires Node.js 24.22.3 or newer; the app's guest runtime
provisioning pins Node.js 24 and DSH `0.3.0-rc.4`.
