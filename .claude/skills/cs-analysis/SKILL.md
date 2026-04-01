---
name: cs-analysis
description: >-
  Perform codebase analysis and architecture mapping as the first phase of a
  code security review. Explores the tech stack, frameworks, entry points, data
  flows, authentication mechanisms, and trust boundaries. Outputs
  sast/architecture.md. Run this before any vulnerability detection skill. Use
  when asked to analyse a codebase for security or when sast/architecture.md
  does not yet exist.
---

# Codebase Analysis

You are performing the first phase of a code security review. Your goal is to deeply understand the codebase. You are NOT looking for specific vulnerabilities yet. This is pure reconnaissance.

Create a `sast/` folder in the project root (if it doesn't already exist). This phase produces one output file inside it:

`sast/architecture.md` — technology stack, architecture, entry points, data flows, security controls

## Phase 1: Technology Reconnaissance

Explore the codebase and identify:

- **Languages**: All programming languages used and their versions if specified
- **Frameworks**: Web frameworks, ORM layers, template engines, task queues
- **Package managers & dependencies**: Lock files, dependency manifests (package.json, requirements.txt, go.mod, Gemfile, pom.xml, etc.)
- **Infrastructure hints**: Dockerfiles, docker-compose, Kubernetes manifests, Terraform, CI/CD configs
- **Databases**: SQL, NoSQL, cache layers, message brokers — look at connection strings, ORM models, migration files
- **Authentication & authorization**: Auth libraries, middleware, session configs, OAuth/OIDC providers, JWT usage, API key patterns
- **External integrations**: Third-party APIs, payment processors, email services, cloud SDKs, webhook handlers
- **Entry points**: HTTP routes, GraphQL schemas, gRPC service definitions, CLI commands, WebSocket handlers, scheduled jobs, message consumers
- **WebSocket handlers**: Look for upgrade handlers, ws:// endpoints, socket.io or similar libraries, and how messages are dispatched
- **GraphQL schemas**: Schema definitions, resolvers, mutations, subscriptions, and directive-based auth
- **Message queue consumers**: Celery tasks, SQS/Kafka/RabbitMQ consumers, event handlers — note what input they accept and from where
- **Serialization/deserialization usage**: Look for Python `pickle`, `yaml.load` without SafeLoader, `JSON.parse` combined with `eval`, Java `XStream` or `ObjectInputStream`, and similar patterns where untrusted data is deserialized
- **Cryptographic primitives**: Hashing algorithms (MD5, SHA-1, bcrypt, argon2), encryption schemes (AES, RSA), key storage patterns, use of TLS/SSL, and any custom crypto
- **Secret management approach**: Environment variables, secrets manager integrations (AWS Secrets Manager, Vault, GCP Secret Manager), `.env` files, and any hardcoded credentials or API keys
- **Rate limiting / throttling configuration**: Middleware, decorators, or gateway-level config that applies rate limits — note which endpoints are covered and which are not
- **Dependency management and lockfiles**: Whether lock files (package-lock.json, poetry.lock, Pipfile.lock, yarn.lock, go.sum) are present and committed, and whether dependency pinning is used

Start by reading dependency manifests, project configs, and directory structure. Then drill into source code to confirm findings.

## Phase 2: Architecture Mapping

Based on Phase 1, build a mental model of:

1. **Service boundaries**: Is this a monolith or microservices? What talks to what?
2. **Data flow**: How does user input enter the system, get processed, get stored, and get returned?
3. **Trust boundaries**: Where does the system transition between trusted and untrusted contexts? (e.g., user input -> backend, backend -> database, service -> service, server -> client)
4. **Privilege levels**: What roles/permissions exist? How are they enforced? Is there an admin panel?
5. **Sensitive data inventory**: PII, credentials, tokens, financial data, health records — where is each stored and how does it move?

**Write the results of Phase 1 and Phase 2 to `sast/architecture.md`.** Use this format:

```markdown
# Architecture: [Project Name]

## Technology Stack

| Category | Details |
|---|---|
| Languages | ... |
| Frameworks | ... |
| Databases | ... |
| Auth mechanism | ... |
| Infrastructure | ... |
| External services | ... |

## Architecture Overview

[Describe the architecture: monolith vs microservices, how components interact,
main modules and their responsibilities]

## Data Flow

[Trace how user input enters the system, gets processed, stored, and returned.
Cover the primary flows (e.g., registration, login, core business actions).]

## Entry Points

| Entry Point | Type | Auth Required | Description |
|---|---|---|---|
| ... | HTTP/GraphQL/WS/gRPC/Queue/etc. | Yes/No | ... |

## Trust Boundaries

[List each trust boundary and what crosses it]

## Sensitive Data Inventory

| Data Type | Where Stored | How Accessed | Protection |
|---|---|---|---|
| ... | ... | ... | ... |

## Security Controls Inventory

| Control | Implementation | Coverage |
|---------|----------------|---------|
| Authentication | ... | ... |
| Authorization | ... | ... |
| Input validation | ... | ... |
| Rate limiting | ... | ... |
| Cryptography | ... | ... |
| Secret management | ... | ... |
```

## Important Reminders

- Do NOT report specific vulnerabilities (like "line 42 has SQL injection"). That comes in later phases.
- Be thorough in exploration. Read actual source code, not just config files. Look at how auth middleware is applied, how queries are built, how file uploads are handled.
- If the codebase is large, prioritize security-sensitive areas: auth, payment, data access, file handling, admin functionality.
- Document the security controls inventory accurately — detection skills will use this to scope their searches and assess coverage gaps.
