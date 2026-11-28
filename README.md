# SCEA — identity-service (Identidade e Acesso)

Parte da 2ª unidade do TED de Arquitetura de Software (UCSal, GR2): o SCEA (Sistema de Controle de Espaços
Acadêmicos) passa de monólito modular a microsserviços com composição por orquestração. Visão geral, portas e
os outros repositórios: [TEDUND2BESMATT1GR2_ORCHESTRATOR](https://github.com/p1lloww/TEDUND2BESMATT1GR2_ORCHESTRATOR).

> **Subir o sistema inteiro** (os 8 projetos, a infraestrutura e o front, com um comando): veja o
> [guia de execução](https://github.com/p1lloww/TEDUND2BESMATT1GR2_ORCHESTRATOR/blob/main/docs/GUIA_EXECUCAO.md).

Este serviço é o módulo **Identidade e Acesso** do monólito: login, contas, perfis, convite e "esqueci minha
senha". É o único que **emite** o token do login e o único que manda e-mail.

```
 gateway ──lb://identity-service──▶ identity-service :8082 ──▶ PostgreSQL próprio :5434 (scea_identity)
                                        │
                                        ├─ SMTP ──▶ Mailpit :1025 (compose do ORCHESTRATOR) ──▶ caixa :8025
                                        └─ registra-se no discovery :8761 como identity-service
```

## Rodar

Requer Java 21 e Docker. O [discovery](https://github.com/p1lloww/TEDUND2BESMATT1GR2_DISCOVERY) precisa estar no
ar; para os e-mails chegarem, também o compose do ORCHESTRATOR (`docker compose up -d`, com o Mailpit).

```bash
cp .env.example .env      # uma vez; SCEA_JWT_SECRET igual ao dos outros serviços
./mvnw spring-boot:run
```

O Spring Boot sobe o `compose.yaml` sozinho (PostgreSQL na porta 5434), aplica as migrations e registra o
serviço no Eureka. Ao parar a aplicação, o container do banco para junto; os dados ficam no volume `identity-db`.

| Endereço | O quê |
|---|---|
| http://localhost:8082/actuator/health | saúde (aberto, sem token; não depende do Mailpit) |
| http://localhost:8082/swagger-ui.html | Swagger (só em desenvolvimento) |
| `localhost:5434`, banco `scea_identity` | PostgreSQL do serviço (`DB_USER` / `DB_PASSWORD` do `.env`) |

Rotas abertas: `POST /auth/login`, `POST /auth/password` (link do e-mail) e `POST /auth/password/forgot`.
Rota interna (o gateway não expõe): `GET /internal/tokens/current`, que o gateway chama com o token do usuário
para saber se ele ainda vale (200) ou foi revogado por logout, perfil retirado ou conta inativa (401).
Rotas internas da `AccountsApi` (IDA-04), para as sagas e o academic: `POST /internal/accounts/professors`
(cria a conta e convida), `PUT .../professors/{id}/login`, `PATCH .../professors/{id}/deactivate`,
`GET /internal/accounts/{id}/professor`, `GET .../{id}/login-email` e `POST /internal/accounts/by-professors`.
Todas exigem um token válido, de qualquer perfil, repassado por quem chama (D54).

**Auditoria (IDA-05):** login (inclusive o falho), logout, links e definição de senha e mudança de perfil gravam o
evento na tabela `audit_outbox`, e uma tarefa a cada 2 s publica na exchange `scea.audit` do RabbitMQ (compose do
ORCHESTRATOR) com a chave `identity.UserAccount`. Nenhuma senha, hash ou token vai no evento (RNF009). O código
fica em `shared/audit/outbox`, o mesmo do academic (EST-06).
Todas as outras exigem o token do login (cabeçalho `Authorization: Bearer ...`). Na primeira subida, o
serviço cria o administrador inicial com `SCEA_ADMIN_EMAIL` e `SCEA_ADMIN_PASSWORD` do `.env`.

## Como está montado

| Parte | Onde | De onde veio |
|---|---|---|
| Banco | `compose.yaml`, `src/main/resources/db/migration` | migrations da pasta `identity/` do monólito |
| Código comum | `br.edu.ucsal.as.scea.shared` | cópia do `shared/` do monólito, **com** `mail` |
| E-mail | `shared/mail/SmtpEmailSender` | do monólito; SMTP pelas variáveis `SMTP_*` |
| Segurança | `shared/security/SecurityConfig`, `identity/service/AuthenticationConfig` | os do monólito sem CORS: login e senha abertos; o token é assinado aqui (HS256, emissor `scea`) e conferido com a versão da conta, então o logout revoga na hora |
| Módulo | `br.edu.ucsal.as.scea.identity` | pacote `identity/` do monólito sem mudança de regra (IDA-02) |

Sem CORS aqui: só o gateway conversa com o navegador.

## Testes

```bash
./mvnw test
```

Usam um PostgreSQL e um Mailpit descartáveis (Testcontainers), por isso precisam do Docker. São os testes do
módulo e do `shared/` herdados do monólito (login, logout, perfis, convite, "esqueci minha senha"), mais as
tabelas criadas pelo Flyway, o health, os tokens recusados (outro segredo, expirado, conta desconhecida) e o
envio de e-mail lido de volta pela API do Mailpit.

## Versões

Spring Boot 4.1.3, Spring Cloud 2025.1.5, Java 21, PostgreSQL 17.
