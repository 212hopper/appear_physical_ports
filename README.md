# Appear Physical Ports

Collects Appear X20 physical-port / VLAN / SFP data into **AppearTV.dbo.appear_physical_ports**. Login `appeartv_sql`. Do not use `master`. Do not use `sa`. Chassis list and device logins come from `dbo.appear_chassis_list`.

`timestamp` is **`datetime2(0)`** (naive UTC, second precision).

## Build locally (no Docker Hub)

Do not pull `hopper212/appear_physical_ports`. Compose builds from this folder:

```bash
docker-compose up -d --build
docker-compose logs -f appear-physical-ports
```

Copy `.env.example` to `.env` and set `SQL_PASSWORD`. Compose defaults:

| Setting | Value |
| --- | --- |
| Host | `10.30.34.1,30001` |
| Database | `AppearTV` |
| Login | `appeartv_sql` |
| Encrypt | `Encrypt=yes;TrustServerCertificate=yes` |
