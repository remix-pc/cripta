# Auditoria de segurança — cripta 1.2.0 (dezembro de 2026)

> Registro histórico da versão 1.2.0. Para configurar a 2.0.0, consulte a [auditoria atual](auditoria-de-privacidade.md) e a [migração](migration.md). A opção antiga de HTTP remoto para Vault foi desativada.

Revisão manual do código de `main` (commit `c89dc3e`), execução da suíte de testes e varredura de dependências.
Cada achado tem um teste. Para os achados em aberto, o teste **afirma o comportamento atual** e deve ser invertido
quando o achado for corrigido; para os corrigidos, o teste afirma a correção.

Testes de auditoria:

- `cripta-migration/src/test/java/io/github/remixpc/cripta/SecurityAuditTest.java`: A1–A9 e R1–R4 (19 testes; todos os achados de core afirmam a correção, e A6 também mostra o limite do TTL sem `evict`)
- `cripta-hibernate/src/test/java/io/github/remixpc/cripta/hibernate/SecurityAuditHibernateTest.java`: A10 (2 testes; afirmam a mitigação)
- `cripta-kms-vault/src/test/java/io/github/remixpc/cripta/kms/VaultSecurityAuditTest.java`: A11 (6 testes, sem Docker; afirmam a correção)
- `cripta-jackson/src/test/java/io/github/remixpc/cripta/jackson/JacksonSecurityAuditTest.java`: A12 (4 testes; afirmam a correção, mais um em `CriptaJackson2ModuleTest`)

Os 31 testes passam. **Todos os achados foram tratados:** A1–A9, A11 e A12 corrigidos, A10 mitigado — veja a seção 3.1.

## 1. Suíte existente

`./mvnw -B -ntp -fae verify` em Windows 11 com JDK 21.0.13 (Temurin) e **sem Docker**:

| Módulo | Resultado |
|---|---|
| cripta-core | 94 testes, 0 falhas (inclui os 13 novos) |
| cripta-hibernate | 28 testes, 0 falhas (antes dos 2 novos) |
| cripta-jackson, cripta-jackson2 | ok |
| cripta-quarkus (runtime e deployment) | ok |
| cripta-spring-boot-starter | ok |
| cripta-kms-gcp, cripta-cli, cripta-benchmarks | ok |
| cripta-spring-data-jdbc, cripta-sample | erro: Testcontainers não acha Docker (`postgres:17-alpine`) |
| cripta-kms-aws, cripta-kms-azure, cripta-kms-vault | erro: Testcontainers (LocalStack, Lowkey Vault, Vault) sem Docker |
| cripta-quarkus-integration-tests | erro na descoberta de `ClienteResourceTest`, provavelmente Dev Services (Postgres) sem Docker |
| cripta-spring-data-r2dbc | não rodou (depende de `cripta-spring-data-jdbc`) |

Todos os erros vêm da falta de Docker. Nenhum teste falhou por asserção. **Ainda não verificados:** os testes de
containers listados acima, o build nativo do Quarkus e os previews Hibernate 8 / Quarkus 4 do CI.

## 2. Dependências

| Dependência | Versão | Situação |
|---|---|---|
| Tink (Java) | 1.24.0 | Sem CVE conhecida. CVE-2026-15432 (comparação não constante no `ChunkedMacVerification`) afeta só até 1.20.x, corrigida em 1.21.0. CVE-2020-8929 afeta só < 1.5. Continuam valendo os "known issues" de todas as versões (maleabilidade do Envelope AEAD, fork safety); o cripta não usa Envelope AEAD. |
| Password4j | 1.8.4 | Nenhuma CVE encontrada. |
| Spring Boot | 4.2.0 | CVE-2026-59411 (Cloud Foundry + Actuator desliga a segurança padrão) afeta 4.1.0–4.1.2, 4.0.0–4.0.9 e 3.5.x, **não 4.2.0**. As CVEs de abril/2026 (CVE-2026-40976 etc.) afetam 4.0.0–4.0.5. |
| Azure identity, AWS/GCP KMS, picocli | ver `pom.xml` | Não verificadas uma a uma. Recomenda-se OWASP dependency-check ou Dependabot no CI. |

Fontes: [Tink known issues](https://developers.google.com/tink/known-issues), [OSV CVE-2026-15432](https://osv.dev/vulnerability/CVE-2026-15432), [Spring CVE-2026-59411](https://spring.io/security/cve-2026-59411), [Spring CVE-2026-40976](https://spring.io/security/cve-2026-40976).

## 3. Achados

Severidade no contexto do modelo de ameaças do projeto (`docs/threat-model.md`).

| Id | Sev. | Onde | Achado | Recomendação |
|---|---|---|---|---|
| A1 | Média — **corrigido** | `FieldCipher.usesPrimaryKey`, `DeterministicCipher.usesPrimaryKey`, `TenantCipher.usesPrimaryKey(String)` | Um valor com prefixo válido e Base64 inválido lança `IllegalArgumentException`. O `FormatFuzzTest` não cobre esses métodos. Efeito: uma única linha corrompida faz o job de re-encriptação da coluna inteira abortar (`ColumnMigrator.reencrypt`, linhas 188/204) e o `/actuator/cripta` mostrar só `error` para a coluna. Quem escreve no banco consegue travar a rotação. | Tratar como "não está na chave primária" (retornar `false`) ou lançar `CriptaException`, e contar como linha ilegível no status. Incluir esses métodos no fuzz. |
| A2 | Média — **corrigido** | `Keyring.wrappedWithPrimary` | Uma linha malformada em `cripta_tenant_key` / `cripta_subject_key` faz `keyWrapStatus()` e `rewrapKeys()` lançarem `IllegalArgumentException` para **todos** os donos. Depois de uma rotação AEAD, o re-wrap das chaves nunca termina, e a chave antiga não pode ser removida. | Capturar por linha, contar como "ilegível" e seguir. |
| A3 | Média — **corrigido** | `TenantCipher.encrypt` → `Keyring.load(create=true)` | Qualquer id de tenant cria e grava uma chave nova, sem lista permitida ou limite. Se o `TenantResolver` derivar o tenant de entrada do usuário (header, subdomínio), um atacante enche `cripta_tenant_key`. | Documentar que o tenant precisa vir de fonte confiável. Oferecer um hook opcional, como `cripta.tenants.allowed` ou um `Predicate<String>`, antes de criar chaves. |
| A4 | Baixa (hardening) — **corrigido** | `FieldCipher.associatedData` vs `Primitives.associatedData` | O AD do `FieldCipher` é `"cripta1|" + context`, sem domínio nem comprimento. O wrap das chaves de tenant usa `"cripta1|tenant-keyset|N:owner"` **com o mesmo keyset AEAD**. Com o contexto `tenant-keyset|4:acme`, `FieldCipher.decrypt` devolve a chave do tenant em claro. Não é explorável com os contextos padrão (`Entidade.campo` não contém `|`), mas contextos customizados (`@JsonEncrypted(context=…)`, `FieldCipher` direto) podem conter. | Rejeitar `|` em contextos do `FieldCipher`, ou migrar para um formato com domínio (novo prefixo `cripta2:`, mantendo a leitura do antigo). |
| A5 | Baixa — **corrigido** | `Keysets.fromJson` | O tipo e os parâmetros do keyset não são validados: AES-128-GCM é aceito como AEAD, e HMAC com tag de 16 bytes como MAC (a row tag encolhe). Contradiz "AES-256" na documentação. | Validar `getParameters()` de cada chave contra `Keysets.parametersFor(purpose)` na carga, com opção explícita para aceitar outros. |
| A6 | Baixa (documentar) — **corrigido** | `Keyring` (cache) | Depois de `forget(tenant)` em um nó, os outros nós continuam decifrando até o TTL do cache (60 s por padrão). | Documentar em `docs/threat-model.md` e na receita LGPD. Oferecer invalidação (evento ou TTL configurável). |
| A7 | Média (operacional) — **corrigido** | `JdbcSubjectKeyStore` (`keyset varchar(4000)`) + `Keyring.rotate` | Cada rotação acrescenta uma chave e nenhuma é removida. No H2, a **14ª rotação** de um tenant estoura a coluna. Os dados continuam legíveis, mas o tenant não pode mais ser rotacionado. `POST /actuator/cripta/{tenant}` chega a esse limite rápido. | Remover chaves antigas depois da re-encriptação do tenant, usar `text`/`clob` no DDL e avisar antes do limite. |
| A8 | Baixa — **corrigido** | `TokenService.sign`, `TokenService.hash` | `null` gera `NullPointerException` em vez de `CriptaException`, o que foge ao contrato documentado. | Validar argumentos. |
| A9 | Informativo — **corrigido** | `RowTagger.input` | O id entra como `String.valueOf(id)`, então `1L` e `"1"` geram a mesma tag. Só importa se a mesma entidade puder ter ids de tipos diferentes, o que não ocorre em JPA. | Nenhuma ação, ou incluir o tipo do id no MAC numa versão futura. |
| A10 | Média — **mitigado** | `EncryptedType` com `cripta.tenants.strict=false` (padrão em `CriptaProperties`) | Com chaves por tenant ligadas, um valor sob a chave da aplicação (`cripta1:`, como linhas anteriores à adoção) é aceito na linha de **qualquer** tenant. Quem escreve no banco move valores legados entre tenants sem detecção. O modo estrito bloqueia isso (testado). | Depois da migração, recomendar `strict=true` na documentação. Avisar no log, na inicialização, quando tenants estão ligados e `strict` está desligado. Considerar `strict=true` como padrão numa versão maior. |
| A11 | Baixa — **corrigido** | `VaultKmsProvider` | Aceita `VAULT_ADDR` com `http://`, e o token `X-Vault-Token` trafega em claro. `NAME` aceita `..`, e `vault-transit://../k` faz a requisição sair de `/v1/` (vai para `/encrypt/k`). A configuração é do operador, então o risco é baixo. | Exigir `https://`, salvo flag explícita ou host loopback. Rejeitar segmentos `.` e `..`. |
| A12 | Baixa/Média — **corrigido** | `CriptaJacksonModule`/`CriptaJackson2Module` (`context()`), `EncryptedType.simpleName` | O contexto padrão é `NomeSimples.propriedade`, sem pacote, e é o mesmo esquema das colunas `@Encrypted`. Um DTO chamado `Cliente` aceita valores da coluna `Cliente.cpf` de um dump. Se a API recebe esse DTO de clientes, vira um oráculo de decifração para dados vazados do banco. Dois DTOs homônimos em pacotes diferentes também aceitam os valores um do outro. | Usar um domínio próprio para JSON (ex.: `json|` + contexto) num formato novo, mantendo a leitura do antigo. Documentar que `@JsonEncrypted` não deve ser aceito de clientes não confiáveis. |

### 3.1. Correções aplicadas

| Id | O que mudou |
|---|---|
| A1 | `usesPrimaryKey` (Field, Deterministic, Tenant) devolve `false` para valor malformado, via `Primitives.decodeOrNull`. O status conta o valor como "em chave antiga" (a coluna não fica `upToDate`), em vez de sumir com um erro. A re-encriptação continua parando nesse valor, de propósito: não dá para re-encriptar o que não decifra, e pular calado esconderia o dano. Mas agora a mensagem diz qual linha é (`Row id=1 in cliente.cpf cannot be decrypted…`). O `FormatFuzzTest` passou a cobrir `usesPrimaryKey`. |
| A2 | `Keyring.wrappedWithPrimary` não lança mais. `rewrapAll` processa todos os donos, conta os que falharam e, no fim, lança `CriptaException` com o total (sem ids, que podem ser dados pessoais). O `CriptaRotation` já registra essa mensagem como aviso. |
| A7 | Novo `TenantCipher.removeOlderKeys(tenant)` (irreversível, documentado em `docs/recipes/multi-tenant.md`). `JdbcSubjectKeyStore` traduz o SQLState 22001 em uma mensagem que explica o limite e o que fazer. **Não** é chamado automaticamente pelo job de rotação: valores sob chave de tenant guardados fora das colunas Hibernate conhecidas (JDBC, R2DBC, código próprio) ficariam ilegíveis. |
| A10 | O padrão `strict=false` foi mantido, porque mudar quebraria dados legados. Com tenants ligados, ler um valor da chave da aplicação registra um aviso, uma vez por contexto, dizendo para re-encriptar e ligar o modo estrito. A documentação explica o risco. Ligar `strict=true` por padrão fica para uma versão maior. |
| A3 | Nova interface `TenantKeyPolicy` (`mayCreateKey(tenant)`) e novo construtor de `TenantCipher` que a recebe. Spring e Quarkus usam o bean se existir; sem ele, tudo é permitido, como antes. A política só barra a **criação** de chaves: um tenant que já tem chave continua funcionando. O tenant recusado recebe `TenantNotAllowedException`, sem o id na mensagem, porque ids recusados costumam vir do atacante. |
| A11 | `VAULT_ADDR` com `http://` só é aceito em loopback (`localhost`, `127.x`, `::1`) ou com `CRIPTA_VAULT_ALLOW_HTTP=true`. Montagem e chave rejeitam `.` e `..`. Só ciphertexts no formato `vault:vN:<base64>` vão para o corpo JSON. O teste com container (`VaultKmsProviderTest`) liga `CRIPTA_VAULT_ALLOW_HTTP`, porque o Vault de desenvolvimento só fala http e o host do Docker pode não ser loopback. |
| A12 | Contextos JSON passam a ser `json:` + contexto, nos módulos Jackson 3 e 2 (que continuam compatíveis entre si). Valores antigos só são lidos com `acceptLegacyContext` (`cripta.json.accept-legacy-context=true` no Spring), que serve para migração. **Quebra a leitura de JSON armazenado por versões anteriores** sem essa flag; está em `docs/migration.md` e como exceção em `docs/stability.md`. A colisão entre DTOs homônimos de pacotes diferentes continua, por desenho: incluir o pacote quebraria valores ao mover classes. |
| A4 | `FieldCipher` rejeita contextos no formato `<nome>\|<número>:...`, que é o formato do AD montado por `Primitives.associatedData` (wrap de chaves de tenant e de titular). Outros contextos com `\|` continuam válidos. Nenhum contexto gerado pelo cripta tem esse formato. A separação completa, com domínio no AD, exige um novo formato (`cripta2:`) e fica para uma versão maior. |
| A5 | `Keysets.fromJson` exige, para toda chave habilitada, os parâmetros que `Keysets.generate`/`rotate` usam no propósito. Um keyset diferente impede a inicialização com uma mensagem que diz o que fazer. `cripta.allow-nonstandard-keysets` / `CRIPTA_ALLOW_NONSTANDARD_KEYSETS` aceita para migração, e `cripta rotate` sempre aceita, porque rotacionar é a saída. Chaves desabilitadas não são verificadas. |
| A6 | Novos `TenantCipher.evict` e `SubjectCipher.evict` descartam a chave do cache do nó na hora; a aplicação chama em todos os nós ao propagar um `forget` (mensagem, evento). Sem isso, o TTL continua sendo o limite, como documentado no README e nas receitas LGPD e multi-tenant. |
| A8 | `TokenService.sign`, `hash` e `verify` lançam `CriptaException` para argumentos nulos. |
| A9 | Tags novas usam o domínio `row2` e o tipo do id (`i:` inteiro, `u:` UUID, `s:` texto, `o:` outro). `verify` aceita também o formato antigo, então os vetores de 0.9 continuam válidos; a linha passa ao formato novo na próxima atualização. Um nó 1.2 não verifica tags escritas pela 1.3 (documentado em `docs/migration.md`). |

## 4. Hipóteses refutadas

| Id | Verificação | Resultado |
|---|---|---|
| R1 | `PasswordHasher.verify` com salt de 1 MB, versão com 20 dígitos e senha de 1 MB | Retorna `false`, nunca lança, < 5 s. O teto de custo (`exceedsCap`) funciona. |
| R2 | `TokenService.verify` com outro contexto, expiração alterada, payload alterado e token expirado | Todos rejeitados. |
| R3 | Injeção de SQL por nomes de tabela e coluna (`ColumnMigrator.ReencryptSpec`, `JdbcSubjectKeyStore`, CLI) | Identificadores validados por regex antes de chegar ao SQL. Os valores vão sempre como parâmetros. |
| R4 | Valor de um tenant decifrado como outro tenant | Rejeitado (AD inclui o tenant e a chave é outra). |
| — | Busca (`SearchIndexes.likePatterns`, `BlindIndexQueryInterceptor`) | Tokens em hex (sem `%`/`_`), padrões passados como parâmetros. |
| — | Mensagens de erro | Não incluem texto puro, chaves nem ids de titular (`SubjectCipher`). Ids de linha aparecem em mensagens do `ColumnMigrator` e ids de tenant em `TenantKeyMissingException`, o que já está documentado. |
| — | `@JsonEncrypted` com texto puro ou valor de outro campo | Rejeitado, sem ecoar o valor. |
| — | Endpoint `/actuator/cripta` | Só existe se exposto explicitamente (`@ConditionalOnAvailableEndpoint`). Não cria chaves para tenants inexistentes. Não tem autorização própria, o que está documentado. |

## 5. Próximos passos sugeridos

1. ~~Corrigir A1, A2, A7 e A10~~ (feito; ver 3.1). Considerar `strict=true` como padrão na próxima versão maior.
2. ~~A3, A11, A12~~ (feito; ver 3.1).
3. ~~A4, A5, A6, A8, A9~~ (feito; ver 3.1). Numa versão maior: um formato com domínio no AD do `FieldCipher` (`cripta2:`), em vez de reservar contextos.
4. Adicionar Dependabot e dependency-check ao CI.
5. Rodar a suíte com Docker para cobrir os módulos de containers.
