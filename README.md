# IT-Wallet Conformance Tool

> [!WARNING]
> **This project is no longer under active development.** It is provided as-is: no new features, specification updates, or enhancements are planned. Test suites may not reflect the latest versions of the IT-Wallet technical specifications, so use it at your own discretion.

Tool for the automated conformance testing of services integrating with the [Italian IT Wallet ecosystem](https://italia.github.io/eid-wallet-it-docs/versione-corrente/en). It helps all actors within the ecosystem—including Relying Parties (RPs), Credential Issuers, Authentic Sources, and Certification Bodies—to develop and validate their implementations.

The primary challenge is ensuring that all solutions are correct, up-to-date, and aligned with official Italian and European technical and regulatory standards. This tool automates a comprehensive suite of tests, providing detailed reports that highlight any errors or discrepancies from the technical specifications.

## Key Goals

- ✅ **Automate Conformance Testing**: Run tests defined by the official Italian technical rules to ensure compliance.
- ✅ **Improve Development Cycles**: Increase implementation quality and efficiency by catching errors early.
- ✅ **Support the Ecosystem**: Provide a reliable tool for both developers integrating with the IT Wallet and regulatory bodies certifying the solutions.

## Key Features

- 🤖 **CI/CD Integration**: Designed to be executed automatically in your CI/CD pipelines.
- 💻 **Headless CLI**: A powerful command-line interface perfect for server and development environments.
- 🌐 **Open Source**: Fully open-source and ready for community contributions.
- 📄 **Detailed Reports**: Generates clear reports on test outcomes (success, failure, not applicable) to quickly identify issues.
- 🐛 **Verbose Debugging**: Offers advanced technical output to simplify debugging and integration.
- 👥 **For Integrators & Certifiers**: Built to serve both entities building solutions and those who verify them.

## 🚀 Getting Started

Follow these steps to get the **IT-Wallet Conformance Tool** running on your local machine.

### Prerequisites

You must have [Node.js >= 22.19.0](https://nodejs.org/en/about/previous-releases) and pnpm installed on your system.

### Installation

#### Using npx (Recommended)

The easiest way to use the tool is via `npx` — no manual installation or cloning required. This will always fetch the latest version of the tool from npm:

Examples:

```bash
npx @pagopa/it-wallet-conformance-tool@latest test:issuance --credential-issuer-uri <url> --wallet-version V1_0
npx @pagopa/it-wallet-conformance-tool@latest test:presentation --presentation-authorize-uri <url> --wallet-version V1_3
```

Or pin a specific version:

```bash
npx @pagopa/it-wallet-conformance-tool@1.2.0 test:issuance
```

---

#### From Source

Alternatively, you can clone the repository and install locally:

1. Clone the repository to your local machine:

   ```bash
   git clone https://github.com/pagopa/wallet-conformance-test
   ```

2. Navigate into the project directory:

   ```bash
   cd wallet-conformance-test
   ```

3. Install dependencies using pnpm:

   ```bash
   pnpm install
   ```

4. Install the CLI globally using pnpm, this will make the `wct` command available system-wide. You can use this command or `pnpm` to launch test as described below.

   ```bash
   pnpm install -g
   ```

5. Build the project

   ```bash
   pnpm build
   ```

6. Verify the installation by checking the version:

   ```bash
   wct --version
   ```

   This should print the current version of the tool (e.g., `1.1.0`).

### Command not found? 🤔

If you encounter an issue where the `wct` command is not available system-wide after installation, you can manually link it. From the root of the wallet-conformance-test directory, run the following commands.

> **Note**: If `pnpm install -g` fails right after a fresh `pnpm install` with an error like:
>
> ```
> ERR_PNPM_NO_PKG_MANIFEST  No package.json found in ~/.local/share/pnpm/global/5
> ```
>
> pnpm's global directory has not been initialized on your system yet. Run `pnpm setup` once and reload your shell (steps 1-2 below) before continuing.

1. Initialize pnpm's global directory:

   ```bash
   pnpm setup
   ```

2. Reload your shell so the updated `PATH` takes effect:

   ```bash
   source ~/.bashrc
   ```

3. Make the script executable:

   ```bash
   chmod +x ./bin/wct
   ```

4. Create a global symbolic link to the command:

   ```bash
   pnpm link --global
   ```

## 🐳 Docker Usage

If you prefer using Docker, you can pull the official image from the GitHub Container Registry or build it locally.

### Pull Image

Pull the latest published image from GHCR with the following command:

```bash
docker pull ghcr.io/pagopa/wallet-conformance-test:latest
```

Then run the CLI, for example to run the issuance test suite:

```bash
docker run --rm ghcr.io/pagopa/wallet-conformance-test:latest test:issuance
```

### Build Image

Alternatively, you can build the Docker image from the source code and assign it a local tag:

```bash
docker build --platform linux/amd64 --tag pagopa/wallet-conformance-test:latest .
```

The `--platform linux/amd64` option forces an amd64 image build. On non-amd64 hosts you may need Docker Buildx (and QEMU) enabled for this to work. The CI workflow publishes multi-architecture images for both `linux/amd64` and `linux/arm64`.

Run the locally tagged image, for example to start issuance test:

```bash
docker run --rm pagopa/wallet-conformance-test:latest test:issuance
```

If you want to mount a local folder for data or configuration:

```bash
docker run --rm -v "$(pwd)/data:/wallet-conformance-test/data" pagopa/wallet-conformance-test:latest [COMMAND]
```

The image prepares the mounted directory at startup and runs the application as
the non-root `node` user. If Docker is running rootless or with a user namespace
that prevents the container from changing ownership, create the directory with
permissions for the invoking user and pass that user explicitly:

```bash
mkdir -p data
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$(pwd)/data:/wallet-conformance-test/data" \
  pagopa/wallet-conformance-test:latest [COMMAND]
```

For an existing root-owned directory, fix its ownership on the host first (for
example, with `sudo chown -R "$(id -u):$(id -g)" data`) or use another writable
directory. The container exits with an actionable error if the mounted path is
still not writable.

### Run Container

To run the tests with the locally tagged image, create a local directory (e.g., data) to store configuration and reports. Then, launch the container, mounting your local directory as a volume. If you pulled the published GHCR image instead, replace `pagopa/wallet-conformance-test:latest` with `ghcr.io/pagopa/wallet-conformance-test:latest`.

First create a directory for your data:

```bash
mkdir -p data
```

Then run the container:

```bash
docker run -v "$(pwd)/data:/wallet-conformance-test/data" pagopa/wallet-conformance-test:latest [COMMAND]
```

Replace [COMMAND] with the specific test command you want to run (e.g., test:issuance).

## ⚙️ Usage

The CLI tool is designed to test a running instance of your Credential Issuer or Relying Party solution. Ensure you have the metadata URL for your service available before you begin.

### Configuration

The tool can be configured using a `config.ini` file or via command-line options. An example `config.example.ini` file is provided with standard values for settings like the data storage directory or Trust Certification Authority references. You can create your own `config.ini` file and specify it using the `--file-ini` option. Command-line options always override settings from the `config.ini` file.

Configuration Hierarchy:

- Command-Line Options (Highest priority)
- Custom .ini File (--file-ini)
- Default .ini File (Lowest priority)

If a mandatory attribute is not defined in either the `.ini` file or as a command-line option, the tool will raise an error.

Examples:

Override a specific value from the command line:

    wct test:issuance --credential-issuer-uri https://my-issuer.example.com

Use a custom configuration file:

    wct test:issuance --file-ini /path/to/my-config.ini

### Wallet Version

The `wallet_version` setting (under the `[wallet]` section) controls which version of the Italian IT Wallet technical specification the tool targets. Different versions define different data models, credential formats, and protocol behaviours. Supported values:

| Value  | Description                                                                                        |
| ------ | -------------------------------------------------------------------------------------------------- |
| `V1_0` | Targets the 1.0.x [specification](https://italia.github.io/eid-wallet-it-docs/releases/1.0.2/en/). |
| `V1_3` | Targets the 1.3.x [specification](https://italia.github.io/eid-wallet-it-docs/releases/1.3.3/en/). |
| `V1_4` | Targets the 1.4.x [specification](https://italia.github.io/eid-wallet-it-docs/releases/1.4.3/en/). |

Set it in your `config.ini`:

```ini
[wallet]
wallet_version = V1_3
```

Or override it at runtime without editing any file — using the CLI option:

```bash
wct test:issuance --wallet-version V1_3
wct test:presentation --wallet-version V1_3
```

Or via an environment variable:

```bash
CONFIG_WALLET_VERSION=V1_3 wct test:issuance
CONFIG_WALLET_VERSION=V1_3 wct test:presentation
```

> **Tip**: Use `V1_4` or `V1_3` when testing against issuers or relying parties that implement a recent specification revision. Use `V1_0` for services that still target the first stable release.

### Wallet Provider Entity Identifier

By default, the mock Wallet Provider publishes the historical identifier
`https://wallet-provider.wct.example.org:<port>`. Integration environments can
override only this public federation identifier, including a path, without
changing the local HTTPS listener:

```ini
[wallet]
wallet_provider_base_url = https://dev.wallet-provider.wct.example.org
port = 3002
```

The same setting is available through the CLI or environment variable:

```bash
wct test:issuance --wallet-provider-base-url https://dev.wallet-provider.wct.example.org
CONFIG_WALLET_PROVIDER_BASE_URL=https://dev.wallet-provider.wct.example.org wct test:issuance
```

### Using Your Own Wallet Provider Cryptographic Material

The tool initially creates and caches local Wallet Provider cryptographic
material. To run the tool with your own Wallet Provider, replace the generated
files with the corresponding certificate and JWKS files issued for your
Wallet Provider:

| File to replace                                    | Required content                                                                          |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `data/backup/wallet_provider_cert`                 | The Wallet Provider certificate associated with the keys used to sign wallet attestations |
| `data/backup/wallet_provider_jwks`                 | The JWKS containing the keys associated with `wallet_provider_cert`                       |
| `data/trust_anchor/localhost/ca_intermediate_cert` | The intermediate CA certificate for your Wallet Provider, issued by the Trust Anchor      |
| `data/trust_anchor/localhost/ca_intermediate_jwks` | The JWKS containing the keys associated with `ca_intermediate_cert`                       |

The certificate and JWKS files must contain matching key material. Keep the
same filenames and replace the files from the repository root:

```bash
cp /path/to/your/wallet_provider_cert data/backup/wallet_provider_cert
cp /path/to/your/wallet_provider_jwks data/backup/wallet_provider_jwks
cp /path/to/your/ca_intermediate_cert data/trust_anchor/localhost/ca_intermediate_cert
cp /path/to/your/ca_intermediate_jwks data/trust_anchor/localhost/ca_intermediate_jwks
```

If your `config.ini` uses custom `backup_storage_path` or `ca_cert_path`
values, replace the files in those configured directories instead. The
Wallet Provider entity identifier must also match the identity in your
certificates; configure it with `wallet_provider_base_url` as described above.

Generated Wallet Provider certificates are tracked with
`wallet_provider_material_metadata.json` in `backup_storage_path`. When the
cached generated certificates expire or no longer match the current
configuration, the tool regenerates them automatically. With an explicit
`wallet_provider_base_url`, certificate files that do not match this
generated-material metadata are treated as user-provisioned material; validation
failures are reported and the files are left untouched.
Material without an explicit `wallet_provider_base_url` is treated as legacy
generated cache and may be refreshed automatically.

> **Important:** Before retrying with your own cryptographic material, delete
> the cached wallet attestation. Replace `V1_X` with the wallet version in use
> (`V1_0`, `V1_3`, or `V1_4`):
>
> ```bash
> rm data/wallet/attestation/V1_X/wallet_cli_instance
> ```
>
> The tool will generate a new attestation using the replacement material.

#### Docker

When running the tool in Docker, replace the files in the host directory that
you mount as `/wallet-conformance-test/data`. Do not replace them only inside a
temporary container, because those changes are lost when the container is
removed:

```bash
docker run --rm \
  -v "$(pwd)/data:/wallet-conformance-test/data" \
  pagopa/wallet-conformance-test:latest [COMMAND]
```

Run the `cp` and `rm` commands above from the host repository directory before
starting the container.

### TLS Unsafe Mode

When testing against local services with self-signed certificates, you can disable TLS certificate verification. This is cross-platform (Windows, macOS, Linux) and disables TLS certificate verification for the entire Node.js process running this tool.

There are three equivalent ways to enable it, listed in priority order (highest first):

1. **CLI flag** (highest priority):

   ```bash
   wct test:issuance --unsafe-tls
   wct test:presentation --unsafe-tls
   ```

2. **Environment variable**:

   ```bash
   CONFIG_UNSAFE_TLS=true pnpm test:issuance
   ```

3. **`config.ini`** (lowest priority):

   ```ini
   [network]
   tls_reject_unauthorized = false
   ```

## 🎯 Running Conformance Tests

The primary function of the tool is to run test suites for the main IT Wallet flows.

1. First create your `config.ini` by copying `config.example.ini` — do **not** rename it. The tool always loads `config.example.ini` as its base configuration layer, so removing it (as a rename would) causes the tool to fail with `Default configuration file not found`.

   ```bash
   cp config.example.ini config.ini
   ```

### Testing the issuance Flow

To test the credential issuance flow, you will use the `test:issuance` command.

#### Using Configuration File

1. Configure your `config.ini` file with the credential issuer URL and credential types:

   ```ini
   [issuance]
   url = https://issuer.example.com
   credential_types[] = dc_sd_jwt_EuropeanDisabilityCard
   ```

2. Run the test command:

   ```bash
   wct test:issuance --tests happy
   ```

The `--tests` option accepts a comma-separated list of issuance test names:

| Value                      | Description                                                         |
| -------------------------- | ------------------------------------------------------------------- |
| `pid`                      | For PID Provider, runs only the tests related to the PID credential |
| `happy`                    | Runs the happy-path issuance flow tests                             |
| `status-list`              | Runs the status list tests                                          |
| `authorization-validation` | Runs the authorization request validation tests                     |
| `credential-validation`    | Runs the credential response validation tests                       |
| `deferred-endpoint`        | Runs the deferred endpoint issuance tests                           |
| `mdoc-data-model`          | Runs the mdoc data model tests                                      |
| `par-validation`           | Runs the pushed authorization request validation tests              |
| `refresh-token`            | Runs the refresh token re-issuance tests                            |
| `sd-jwt-data-model`        | Runs the SD-JWT data model tests                                    |
| `token-validation`         | Runs the token response validation tests                            |

#### Using Command-Line Options

1. Alternatively, bypass the configuration file and specify parameters directly:

   ```bash
   wct test:issuance --tests happy --credential-issuer-uri https://issuer.example.com --credential-types dc_sd_jwt_EuropeanDisabilityCard
   ```

During the test, verbose logs will be printed to the console, informing you of progress and any anomalies.

The pre-configured happy flow tests and security tests validate the issuance of the `--credential-types` credential. To modify this default setting, refer to the instructions below.

> **Note**: By default, credentials generated during testing are not saved to disk. However, you can configure the tool to save them locally for presentation phase. You can configure that using `config.ini` with `save_credential = true` or using cli option `--save-credential`

**📖 For detailed test configuration and customization**, see the comprehensive [Internal Test Configuration Guide](./tests/docs/TEST-CONFIGURATION-GUIDE.md). If you want to create external test specs see the comprehensive [External Test Configuration Guide](./tests/docs/ISSUANCE-TESTING-GUIDE.md).

These guides cover:

- Quick start with default configurations
- Custom credential types and multiple configurations
- Environment-based configuration
- Custom step classes and advanced options

### Testing the Presentation Flow

#### Using Configuration File

1. Ensure your `.ini` file is configured with the correct URL for the credential identifier you wish to test, `config.ini`:

   ```ini
   [presentation]
   authorize_request_url = ...
   authorize_request_script = ...
   ```

2. Similarly, to test the presentation flow, you will use the `test:presentation` command:

   ```bash
   wct test:presentation [OPTIONS]
   ```

#### Using Command-Line Options

1. Alternatively, bypass the configuration file and specify parameters directly with the authorization url:

```bash
wct test:presentation --presentation-authorize-uri https://rp.example.com
```

or pointing to a dynamic script that generates the authorization url:

```bash
wct test:presentation --presentation-authorize-script ./authorize.js
```

**📖 For full details** — including how to write and adapt the authorize script, all CLI options, environment variables, and credential sources — see the **[Presentation Testing Guide](./tests/docs/PRESENTATION-TESTING-GUIDE.md)**.

> **Note**:
> The credentials used during the presentation tests will include both the credentials saved during the issuance tests and the auto-generated PID (dc_sd_jwt_PersonIdentificationData).

#### Test Reports

Upon completion of a test suite, the tool generates a comprehensive report (e.g., an HTML file) summarizing the results. The report will clearly detail:

- Success Cases: Tests that passed validation.
- Failure Cases: Tests that failed, with details to help identify the root cause.
- Non-Executable Cases: Tests that were skipped and why.
- Additional Data: Verbose logs and other debugging information.

## 📊 Reports

Every test run is automatically persisted to a local SQLite database (`data/wct.db`). After one or more runs you can inspect the history and generate a formatted report without re-running any tests.

### How It Works

The built-in `ConformanceReporter` (a Vitest reporter) hooks into each test run and writes every result to the database in real time. For each test case it stores:

- The **requirement ID** (`CI_001`, `RPR-001`, …) parsed from the test title
- The **result**: `PASS`, `FAIL`, or `NOT_REACHED` (test could not execute)
- A timestamp and, on failure, the error message

Each run is identified by a UUID and carries an overall status (`PASSED`, `FAILED`, or `INCOMPLETE`) derived from the aggregate results.

### Listing Runs

```bash
wct report list
# or the shorter alias
wct report ls
```

Prints one row per recorded run:

```
RUN ID                               STARTED AT               CLOSED AT                STATUS     CHECKS
b3f2a1c0-...                         2026-06-17T10:00:00.000Z 2026-06-17T10:01:45.000Z PASSED     42
```

### Generating a Report

```bash
wct report create <run_id|latest> <format> [--view <view>]
```

| Argument / Option  | Values                                     | Description                        |
| ------------------ | ------------------------------------------ | ---------------------------------- |
| `<run_id\|latest>` | UUID from `report list`, or `latest`       | Which run to generate a report for |
| `<format>`         | `html`, `pdf`                              | Output file format                 |
| `--view`           | `both` (default), `executive`, `technical` | Which view(s) to include           |

The report file is written to the **current working directory**:

```
conformance-report-<run_id>.<format>
```

#### Examples

HTML report for the most recent run (both views, default):

```bash
wct report create latest html
```

PDF with only the executive summary:

```bash
wct report create latest pdf --view executive
```

Technical-only HTML for a specific run:

```bash
wct report create b3f2a1c0-1234-... html --view technical
```

### Report Views

| View        | Content                                                                                                                                            | Audience                           |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| `executive` | High-level compliance narrative: overall score as a percentage, pass / fail / partial counts, and a highlighted box listing any critical failures. | Stakeholders, certification bodies |
| `technical` | Full check-by-check breakdown with requirement IDs, results, and failure messages for every test case.                                             | Developers, integrators            |
| `both`      | Interactive HTML with a tab switcher between the two views above (default).                                                                        | All audiences                      |

> **Note**: When generating a PDF with `--view both`, both sections are rendered sequentially in the document without the interactive switcher.

## 📋 Official Test Plans

The tests executed by this tool are a **subset of the official conformance tests** defined within the [IT Wallet Technical Specifications](https://italia.github.io/eid-wallet-it-docs/versione-corrente/en). Specifically, they implement part of the test plans documented in the [Test Plans section](https://italia.github.io/eid-wallet-it-docs/versione-corrente/en/test-plans.html) of the official documentation. See [Test Execution Reference](./tests/docs/TEST-EXECUTION-REFERENCE.md) for more details.

This ensures that implementations validated by this tool are aligned with the requirements established by the Italian technical rules for the IT Wallet ecosystem.

## 🪪 Automatic Mock PID Generation

The tool **automatically generates a mock PID (Person Identification Data)** credential for testing purposes. This allows you to run conformance tests without needing a real credential from an official issuer.

> Currently, `dc_sd_jwt_PersonIdentificationData` (PID) is the only credential used for presentation in this project. Other credential types are not yet supported for presentation flows.

### How It Works

The mock PID is generated in the **SD-JWT VC** (Selective Disclosure JWT Verifiable Credential) format, which is the standard format used in the Italian IT Wallet ecosystem. All personal data fields are selectively disclosable, meaning they can be individually revealed during presentation flows.

The mock PID credential uses a **fictitious issuer** with the value `https://issuer.example.com`.

The credential is **signed with auto-generated mock keys** created locally by the tool. These keys are part of a **local Trust Anchor** federation setup, described in the section below.

> ⚠️ **Important**: The solution under test **must not** fetch issuer data from the `/.well-known/openid-federation` endpoint. Instead, it should perform verification using either:
>
> - The `trust_chain` claim in the credential header, or
> - The `x5c` (X.509 certificate chain) parameter
>
> Additionally, **Trust Anchor validity checks must be disabled** during testing, as the mock credentials use locally generated keys that are not part of a real trust infrastructure.

This ensures that your implementation correctly handles trust verification through the credential itself, rather than relying on external federation metadata lookups.

### What is Generated

When running tests, the tool creates a sample PID credential containing fictional Italian citizen data.

**Selectively disclosable claims** (included in the SD-JWT disclosure frame):

- **Personal Information**: Given name, family name, and birth date
- **Place of Birth**: Italian location
- **Nationality**: Italian (IT)
- **Administrative Number**: A sample personal administrative number
- **Validity**: The credential is set to expire one year from generation

**Non-selectively disclosable claims** (present in the JWT payload, not in disclosure frame):

- **`verification`**: An Italian domestic mandatory extension (per ARF HLR PID_06) asserting the identity verification method and assurance level:

  ```json
  {
    "trust_framework": "it_cie",
    "assurance_level": "high"
  }
  ```

  `trust_framework: "it_cie"` reflects that PID issuance is gated on the CIE identity infrastructure. `assurance_level: "high"` corresponds to LoA High (eIDAS High), the level required for PID issuance. Look under /dumps folder for more detail.

> **Note (V1_3 and V1_4 only)**: The `verification` claim is specific to the V1.3+ data model. V1_0 uses a different PID data model and does not include this claim.

## 🔐 Local Federation Servers

The tool spins up several **local HTTPS servers** that provide OpenID Federation metadata used during conformance testing. Together they simulate a complete federation hierarchy — Trust Anchor → Wallet Provider → Credential Issuer — so that issuers and relying parties under test can resolve and validate entity configurations without any external dependency.

| Server                | Hostname                            | Default Port | Purpose                                                           |
| --------------------- | ----------------------------------- | ------------ | ----------------------------------------------------------------- |
| **Trust Anchor**      | `trust-anchor.wct.example.org`      | `3001`       | Root of trust — serves `openid-federation` and `/fetch` endpoints |
| **Wallet Provider**   | `wallet-provider.wct.example.org`   | `3002`       | Exposes the Wallet Provider entity configuration and JWKS         |
| **Credential Issuer** | `credential-issuer.wct.example.org` | `3003`       | Exposes the mock PID issuer entity configuration                  |

### DNS Resolution Requirement

Because these servers listen on HTTPS (port 443 implied by the canonical URLs), the three hostnames **must resolve to `127.0.0.1`** on the machine where the tests run. This is required so that services under test can reach the federation endpoints advertised in credentials and entity configurations.

#### macOS / Linux

Add the following line to `/etc/hosts` (requires `sudo`):

```bash
sudo sh -c 'echo "127.0.0.1  trust-anchor.wct.example.org wallet-provider.wct.example.org credential-issuer.wct.example.org" >> /etc/hosts'
```

Or open the file manually:

```bash
sudo nano /etc/hosts
```

And append:

```
127.0.0.1  trust-anchor.wct.example.org wallet-provider.wct.example.org credential-issuer.wct.example.org
```

#### Windows

Open **Notepad** (or any text editor) **as Administrator**, then open the file:

```
C:\Windows\System32\drivers\etc\hosts
```

Append the following line and save:

```
127.0.0.1  trust-anchor.wct.example.org wallet-provider.wct.example.org credential-issuer.wct.example.org
```

> **Tip:** You can also run the following command in an **Administrator PowerShell** prompt:
>
> ```powershell
> Add-Content -Path "C:\Windows\System32\drivers\etc\hosts" -Value "127.0.0.1  trust-anchor.wct.example.org wallet-provider.wct.example.org credential-issuer.wct.example.org"
> ```

### Automatic Startup

All three servers **automatically start when you run tests**. The global test setup handles the server lifecycle:

- Starts all servers before tests begin
- Stops all servers after all tests complete

No manual intervention is required when running test suites.

### Manual Startup

If you need to run the Trust Anchor server independently (e.g., for development or debugging), you can start it manually:

```bash
pnpm ta:server
```

The server will start on port `3001` by default.

### Bind Address

By default, all three servers bind to `127.0.0.1`, making them reachable only from the local machine. When running inside a container or on a remote host where the service under test needs to reach back to these servers, bind them to all interfaces instead.

There are two ways to configure it, listed in priority order (highest first):

1. **Environment variable** (highest priority):

   ```bash
   OIDF_SERVERS_BIND_ADDRESS=0.0.0.0 pnpm test:issuance
   ```

2. **`config.ini`** (lowest priority):

   ```ini
   [network]
   bind_address = 0.0.0.0
   ```

> **Note**: Binding to `0.0.0.0` exposes the servers on all network interfaces. Use this only in controlled environments (CI, Docker networks, private LANs) — never on a public-facing host.

## 🤝 Contributing

Contributions are what make the open-source community such an amazing place to learn, inspire, and create. Any contributions you make are greatly appreciated.

1. Fork the Project
2. Create your Feature Branch (git checkout -b feature/AmazingFeature)
3. Commit your Changes (git commit -m 'Add some AmazingFeature')
4. Push to the Branch (git push origin feature/AmazingFeature)
5. Open a Pull Request

Please see the CONTRIBUTING.md file for more details on our code of conduct and the process for submitting pull requests.
