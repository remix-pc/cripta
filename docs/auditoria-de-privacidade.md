# Auditoria de privacidade do Cripta 2.0.0

Consulte a [migração](migration.md) e a [verificação dos 24 módulos](release.md). Esta revisão interna cobre os cenários descritos abaixo.

## Conclusão

Um objeto Java com dados pessoais em campos comuns pode sair em texto aberto quando o serializador ignora anotações. O teste de controle em `SerializationPrivacyTest` reproduz isso com Jackson. A garantia de transporte depende do ponto onde os dados são cifrados. A aplicação remetente deve entregar ao primeiro componente externo somente os bytes produzidos por `Sender.seal`. O destinatário deve validar a mensagem antes de usar `Recipient.open`. Consulte o [guia de E2EE](e2ee.md).

A revisão cobriu código de produção, testes e exemplos deste repositório. O escopo foi o tratamento de dados em memória, no transporte, na persistência e nos diagnósticos. Não houve avaliação independente do protocolo, dos ambientes de produção ou de cada dependência transitiva.

## Achados e correções

| Prioridade | Caminho de exposição | Medida aplicada | Evidência |
|---|---|---|---|
| Alta | Um serializador que ignora anotações pode ler componentes de records e campos privados | O exemplo usa campos transitórios, acesso explícito e propriedades cifradas. O transporte recebe somente bytes selados. | SerializationPrivacyTest, BrokerDeliveryTest |
| Alta | Acesso por reflexão ao conteúdo de Sensitive, aos objetos de serviço e às chaves de API | Referências sensíveis são transitórias. A chave de API deixou de ser um record. | DeliveryTest, PrivacyBoundaryTest |
| Alta | Configuração serializada com getters de chave mestra, pepper, URI e keysets | Segredos têm escrita por configuração e leitura interna. O resumo omite a URI. | CriptaAutoConfigurationTest |
| Alta | O comando Keygen do core imprimia uma nova chave mestra na ausência de configuração | Exige uma chave existente ou KMS. Apenas keysets protegidos vão para a saída padrão. | PrivacyBoundaryTest |
| Alta | Falhas de conversão após decifrar podiam incluir o valor original em mensagens e causas | Conversores Hibernate e Jackson geram erros controlados. A exceção da biblioteca descarta a causa externa. | ConversionPrivacyTest, CriptaJacksonModuleTest, CriptaJackson2ModuleTest |
| Alta | Erros de JDBC ou de provedores podiam alcançar logs, respostas de rotação e Actuator | Mensagens estáveis sem conteúdo do driver ou do provedor. Os erros de lote perdem detalhes da instrução SQL. | ColumnMigratorTest, CriptaRotationOwnerKeysTest |
| Alta | A configuração permitia HTTP remoto no Vault e na substituição explícita de endpoint do AWS KMS | O Cripta exige HTTPS fora do loopback e recusa credenciais embutidas, parâmetros e fragmentos. | VaultSecurityAuditTest, PrivacyBoundaryTest |
| Média | Identificadores pessoais em logs de acesso, erros de linha, contexto e tenant | O log padrão contém ação, tipo de entidade e campos. Identificadores continuam disponíveis ao consumidor de auditoria autorizado. | RowTagTest, PrivacyBoundaryTest, SecurityAuditTest |
| Média | Um mapa estático retinha o agregado original após gravações canceladas ou com falha | Associações fracas por identidade e por instância dos callbacks JDBC e R2DBC. | Revisão do código de RelationalEncryption e testes de persistência |

O endpoint de rotação deixou de usar o identificador do tenant no caminho. Use o corpo JSON do POST e desative a captura do corpo no proxy. Os exemplos estão no [guia de migração](migration.md).

## Verificação reproduzível

Com Java 21 e Docker, execute `./mvnw -B -ntp clean verify`. O teste de brokers inicia Kafka e RabbitMQ, publica uma mensagem sintética, confere os bytes, força falha de publicação no RabbitMQ e verifica as entregas nas filas de falha. O teste confere também os logs dos contêineres e a rejeição de entrada em texto aberto. A suíte do exemplo inspeciona os bytes no PostgreSQL e a proteção contra repetição.

`CriptaAssertions.assertNoPlaintext` reconhece marcadores literais, Base64 comum e de URL, hexadecimal e listas simples de bytes. A verificação de logs no CI procura marcadores literais. Esses controles não detectam toda transformação, truncamento ou fragmentação possível.

## Limites para implantação

- Trate DTOs, entidades JPA, parâmetros de configuração e valores de `Sensitive.reveal()` como material local. Bibliotecas com acesso irrestrito à memória podem ler campos transitórios. Um serializador arbitrário pode chamar métodos ou ignorar todas as convenções.
- Cadastre chaves públicas por uma fonte autenticada independente do intermediário. Restrinja também as permissões de KMS, os perfis de nuvem e as variáveis de ambiente do processo. A validação do Spring cobre beans conhecidos e configurações do starter.
- Restrinja o ingresso do broker aos publicadores autorizados. Um produtor que contorne a biblioteca pode publicar texto aberto antes de qualquer validação do consumidor. Desative captura de corpos, parâmetros SQL e mensagens de erro brutas em proxies, APM e instrumentação externa.
- Use TLS autenticado nos serviços e brokers. Os contêineres de teste locais usam dados fictícios. O teste HTTP examina o corpo produzido pelo cliente Java e não cobre proxies reais. Configurações próprias de SDKs e clientes externos exigem validação separada.
- Mantenha URLs, nomes de tópico, cabeçalhos, chaves de partição e identificadores livres de dados pessoais. Tamanho, horário e identificadores opacos de roteamento continuam visíveis. Bancos de repetição e revogação são componentes de confiança.
- Migrações de dados abertos acessam valores antigos em claro. Isole a execução e desative logs de parâmetros. O perfil de criptografia de campos decifra dados dentro da aplicação. Não use esse perfil em intermediários.
- A opção interativa explícita da CLI para exibir uma chave pode deixar histórico em gravações de terminal. Prefira um KMS. Revise arquivos locais de assinatura e exclua segredos dos contextos de build e dos backups sem proteção.
