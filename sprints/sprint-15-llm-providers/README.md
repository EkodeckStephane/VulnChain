# Sprint 15 — Fournisseurs LLM (Gemini + consolidation DeepSeek)

- Date de début : 2026-05-21
- Date de fin cible : 2026-05-21
- Objectif : Compléter la couche LLM multi-fournisseur en implémentant réellement le client Gemini, afin que les exécutions expérimentales sur `gemini-3-flash-preview` reposent sur du code intégré (et non sur un fournisseur silencieusement ignoré). DeepSeek est déjà couvert via `OpenAIClient`.

## Contexte

Les métadonnées d'exécution (`experimentations/<projet>/run_metadata.json`) montrent deux modèles réellement utilisés : `deepseek-chat` (Sprint 14) et `gemini-3-flash-preview` (Sprint 15). Or, dans le code :

- **DeepSeek** est géré par `OpenAIClient` (API compatible, `base_url=https://api.deepseek.com`, `strict_json_schema=False`). Couvert, testé (`test_llm_config.py`).
- **Gemini** était déclaré dans `Provider` et `_API_KEY_VAR` mais `_build_client` retournait `None` (commentaire « not implemented in this story »). Tout run Gemini retombait donc sur un autre fournisseur ou échouait silencieusement.

Cette story ferme l'écart entre ce qui est revendiqué (article §6) et ce qui est implémenté.

## Epics

### Epic 1 — Client Gemini
- Objectif : adapter `google-genai` au protocole `LLMClient`.
- Stories :
  - [`S15.1` — Client Gemini](stories/S15.1-gemini-client.md) — `En revue`

## Bilan

À compléter après validation utilisateur. Livré : `llm/gemini_client.py`, câblage `config._build_client`, prix `gemini-3-flash-preview`, tests `test_llm_gemini.py`.
