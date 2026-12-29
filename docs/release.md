# Verifying Cripta 2.0.0

Use JDK 21, the repository Maven wrapper and a running Docker daemon accessible to Testcontainers. Allow time and disk space for the first image downloads. Keep signing credentials and production keys out of the test environment.

## One reactor build

From the repository root run `./mvnw clean verify` on Unix or the following command in PowerShell.

```powershell
.\mvnw.cmd clean verify
```

1. Check the exit code and the Maven reactor summary. All 24 projects including the parent must report success in a single run. After a fix, repeat the full command.
2. Check the test summaries and confirm that `BrokerDeliveryTest` ran with Kafka and RabbitMQ. Inspect the build output for the synthetic markers listed in the CI workflow. Keep raw logs private.
3. Check the packaged command line application.

```sh
java -jar cripta-cli/target/cripta-cli-2.0.0-all.jar --version
java -jar cripta-cli/target/cripta-cli-2.0.0-all.jar --help
```

The version command should print `cripta 2.0.0`. The local 2.0.0 preparation run completed all 24 projects in 2 min 59 s. Maven reported 240 tests with zero failures, errors or skips. No CI canary matched the captured output. These checks cover the tested paths and synthetic data only.

## Release boundaries

Review [breaking changes](migration.md), [API stability](stability.md) and the [threat model](threat-model.md). The E2EE wire format is experimental. Quarkus native and the Hibernate 8 and Quarkus 4 compatibility jobs run separately from the default JVM build.

The default verification does not sign or publish artifacts. The `release` profile requires separate signing and Central credentials. The sample, benchmarks and Quarkus integration tests participate in verification and skip deployment. Check publication status before directing consumers to Maven Central.
