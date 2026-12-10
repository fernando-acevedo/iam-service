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
dotnet user-secrets set "ConnectionStrings:IamDb" "..." --project src/Iam.Api
dotnet build
dotnet test
dotnet run --project src/Iam.Api
```

## Notas de configuración

- `OpenApi:Enabled` (expone `/openapi` y `/scalar` fuera de Development) no debe activarse en producción.

## Documentación

- [Análisis y diseño](docs/IAM-Analisis-Diseno.md)
