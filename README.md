# IAM Service

[![CI](https://github.com/fernando-acevedo/iam-service/actions/workflows/ci.yml/badge.svg)](https://github.com/fernando-acevedo/iam-service/actions/workflows/ci.yml)

Microservicio de autenticación y autorización: JWT RS256 con JWKS, refresh tokens con rotación, RBAC con permisos granulares y soporte multi-aplicación.

> Estado: en construcción – fase 0.

## Stack

.NET 10, ASP.NET Core Identity, EF Core, Azure SQL.

## Estructura

```
src/
  Iam.Api              # host ASP.NET Core (endpoints, configuración)
  Iam.Application      # casos de uso
  Iam.Domain           # entidades y reglas de dominio
  Iam.Infrastructure   # EF Core, Identity, persistencia
tests/
  Iam.UnitTests
  Iam.IntegrationTests
docs/                  # análisis y diseño
```

## Desarrollo local

Requisitos: SDK de .NET 10+ y Docker.

```bash
cp .env.example .env
docker compose up -d
# Server=127.0.0.1,14333;... (usar 127.0.0.1: "localhost" puede resolver a ::1 y dar timeout)
dotnet user-secrets set "ConnectionStrings:IamDb" "..." --project src/Iam.Api
# Clave RSA de firma JWT (2048, PKCS#8) generada y guardada en user-secrets sin imprimirla:
node tools/new-signing-key.mjs
dotnet build
dotnet test
dotnet run --project src/Iam.Api
```

## Notas de configuración

- `OpenApi:Enabled` (expone `/openapi` y `/scalar` fuera de Development) no debe activarse en producción.
- `Jwt:Issuer` es obligatorio en cada entorno (sin valor el arranque falla).
- `ForwardedHeaders:Enabled` (default `false`): en Azure App Service se activa con esa setting (`ForwardedHeaders__Enabled=true`), porque el front-end de Azure es el único origen del tráfico y sus cabeceras `X-Forwarded-*` son confiables. Sin ella, la partición por IP del rate limit usa la IP de la conexión.

## Decisiones de diseño

- Impurezas deliberadas: `Domain` usa los tipos de ASP.NET Core Identity y `Application` referencia EF Core (`IIamDbContext` expone `DbSet`).

## Documentación

- [Análisis y diseño](docs/IAM-Analisis-Diseno.md)
