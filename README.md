# Alertas — Mapa de Cibersegurança & Meteorologia (Backend FastAPI + App Android MapLibre)

Sistema de monitorização geográfica que combina **alertas de cibersegurança** e **alertas meteorológicos** (cheias, tempestades, precipitação forte e agitação marítima):

1. **Backend Python (`backend/`)**:
   - Consulta periodicamente APIs de **cibersegurança**:
     - **DShield (SANS ISC)** — activo por defeito, sem necessidade de chave de API.
     - **AbuseIPDB** — activado automaticamente ao definir `ABUSEIPDB_API_KEY`.
     - **AlienVault OTX** — activado automaticamente ao definir `OTX_API_KEY`.
   - Consulta periodicamente API **meteorológica global** (sem necessidade de chave de API):
     - **GDACS (Global — ONU / Comissão Europeia)** — alertas globais de cheias (`FL`) e ciclones/tempestades (`TC`).
   - Normaliza data/hora, domínio (`cyber` / `weather`), severidade e categoria (`port_scan`, `brute_force`, `web_attack`, `ddos`, `malware`, `recon`, `flood`, `storm`, `weather_other`).
   - Resolve a localização dos IPs por **GeoIP** (`ip-api.com` em lote ou ficheiro local MaxMind `GEOIP_MMDB_PATH`) com **cache SQLite** (`data/alertas.db`); alertas meteorológicos usam coordenadas oficiais directamente.
   - Expõe endpoints JSON (`/api/alerts`, `/api/alertas`, `/api/alerts.geojson`, `/api/health`, `POST /api/sync`) com filtro por `domain`, `category`, `source`, `severity` e `since_hours`, além da **vista web de mapa e diagnóstico** em `/` (MapLibre GL JS + OpenFreeMap).

2. **App Android (`android/`)**:
   - Construída em **Kotlin + Jetpack Compose** (Material 3) com **MapLibre Native SDK** (`org.maplibre.gl:android-sdk-opengl`) e estilos vectoriais gratuitos do **OpenFreeMap** (sem chave de API obrigatória).
   - Alterna entre vista de **Mapa interactivo** (camadas distintas para cibersegurança e meteorologia, toque para ver detalhes) e **Lista de eventos**, com filtros por domínio (`Todos`, `Ciber`, `Meteorologia`), categoria e janela temporal (`6h`, `24h`, `48h`).
   - Configuração in-app do URL do servidor backend (por defeito `http://10.0.2.2:8000` para Emulador Android) e fallback automático para modo de demonstração quando offline.

---

## Como executar o Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# Arrancar o servidor (API + agendador periódico + vista web em http://localhost:8000)
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### Executar apenas uma sincronização (ex.: cron / GitHub Actions)

```bash
cd backend
source .venv/bin/activate
python -m app.sync
```

### Correr testes do Backend

```bash
cd backend
source .venv/bin/activate
pytest
```

---

## Como compilar e executar a App Android

```bash
cd android
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

Com um emulador ou dispositivo ligado (`adb` / `android` CLI):

```bash
cd android
android run
```

> **Nota de rede:** No Emulador Android, o endereço `http://10.0.2.2:8000` liga directamente ao backend a correr em `localhost:8000` no computador. Num telemóvel físico na mesma rede Wi-Fi, abra o ícone de definições (⚙️) na barra superior da app e indique `http://<IP-DO-SEU-MAC>:8000`.

---

## Publicação gratuita 24/7 com GitHub Actions + GitHub Pages

O repositório inclui o workflow [`.github/workflows/update-alerts.yml`](.github/workflows/update-alerts.yml) que, a cada 15 minutos, recolhe os eventos recentes (DShield por defeito + AbuseIPDB/OTX se configurados nos *Secrets*), resolve GeoIP com cache persistente e publica o mapa web e os ficheiros JSON/GeoJSON no **GitHub Pages** (`HTTPS`).

### Passos de configuração no GitHub
1. Crie um repositório no GitHub (ex.: `alertas`) e faça *push* deste projecto para o ramo `main`:
   ```bash
   cd /Users/paulo/.gemini/antigravity/scratch/alertas
   git init -b main
   git add .
   git commit -m "Versão inicial do projecto Alertas"
   git remote add origin https://github.com/<SEU-UTILIZADOR>/alertas.git
   git push -u origin main
   ```
2. No GitHub, abra **Settings → Pages → Build and deployment → Source** e seleccione **GitHub Actions**.
3. *(Opcional)* Para incluir também AbuseIPDB e/ou AlienVault OTX, vá a **Settings → Secrets and variables → Actions → New repository secret** e adicione `ABUSEIPDB_API_KEY` e/ou `OTX_API_KEY`.
4. Abra o separador **Actions**, seleccione **Actualizar Alertas e Publicar no GitHub Pages** e clique em **Run workflow** (ou aguarde o *deploy* automático após o *push*).
5. Quando terminar, o seu mapa web e API estática ficarão disponíveis em:
   - Mapa web: `https://<SEU-UTILIZADOR>.github.io/alertas/`
   - JSON de alertas: `https://<SEU-UTILIZADOR>.github.io/alertas/api/alerts.json`
   - GeoJSON: `https://<SEU-UTILIZADOR>.github.io/alertas/api/alerts.geojson`
6. Na **app Android**, abra as definições (⚙️), introduza `https://<SEU-UTILIZADOR>.github.io/alertas` e toque em **Guardar** — passa a funcionar em qualquer rede (4G/5G, empresa ou casa), mesmo com o Mac desligado!
# alertas
