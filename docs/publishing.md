# Publishing to Maven Central

Everything here uses your accounts and your key. The POMs are ready: groupId `io.github.remix-pc`, sources, javadoc and signatures. `cripta-sample` and `cripta-benchmarks` are never published.

## Once

1. **Namespace.** Sign in to [central.sonatype.com](https://central.sonatype.com) with the GitHub account `remix-pc`. The `io.github.remix-pc` namespace is then verified automatically. Check it under *Namespaces*.
2. **Token.** *View Account → Generate User Token*. You get a username and a password; the password is shown only once.
3. **GPG key.** Create a signing key and publish it to a keyserver, so Central can check the signatures:

   ```sh
   gpg --full-generate-key                      # RSA 4096, your name and e-mail
   gpg --list-secret-keys --keyid-format long   # the id after "rsa4096/"
   gpg --keyserver keys.openpgp.org --send-keys <KEY_ID>
   ```

   keys.openpgp.org sends a confirmation e-mail. Click it, or the key is published without your name and Central rejects it.

## Each release, from GitHub Actions

1. **Secrets, once.** Add them under *Settings → Secrets and variables → Actions*:

   | Secret | Value |
   |---|---|
   | `CENTRAL_USERNAME` | token username |
   | `CENTRAL_TOKEN` | token password |
   | `GPG_PRIVATE_KEY` | output of `gpg --armor --export-secret-keys <KEY_ID>` |
   | `GPG_PASSPHRASE` | the key's passphrase |

2. **Tag the release.** The version in the POMs must not end in `-SNAPSHOT`, and CI must be green for the tag.
3. **Upload.** Go to *Actions → Publish to Maven Central → Run workflow* and pick the tag (for example `v1.0.0`).
4. **Publish.** At central.sonatype.com, under *Deployments*, check the upload and press **Publish**. Nothing is public before that click. Artifacts show up on Maven Central in about 30 minutes.

## Or from your machine

1. **Settings.** Put the token in `~/.m2/settings.xml`:

   ```xml
   <settings>
     <servers>
       <server>
         <id>central</id>
         <username>TOKEN_USERNAME</username>
         <password>TOKEN_PASSWORD</password>
       </server>
     </servers>
   </settings>
   ```

2. **Upload.** Run `./mvnw -P release deploy` **without `-B`**: in batch mode the GPG plugin may not ask for the passphrase, and signing fails. Or set `MAVEN_GPG_PASSPHRASE`.

   With the GPG bundled in Git for Windows, signing from PowerShell fails with "exit code 2" when `keyboxd` is on: it can't start outside Git Bash. Comment out `use-keyboxd` in `~/.gnupg/common.conf` and re-import your public key.
3. **Publish.** Press **Publish** in the Portal, as above.

## After publishing

A version on Central can never be changed or deleted. If something is wrong, release a new version, such as 1.0.1. Then start the next version: set the POMs to `1.1.0-SNAPSHOT`.
