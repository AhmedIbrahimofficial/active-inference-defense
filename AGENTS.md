<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.
<!-- LOVABLE:END -->
- Installer: installer/ folder (Windows wizard + aiss CLI)

## UDL API Key Authentication

All UDL FastAPI routes (`/api/udl/*`) require an API key:
- Header: `X-AISS-UDL-Key: <key>`
- Query: `?udl_key=<key>`

The key is loaded from (priority order):
1. `AISS_UDL_API_KEY` environment variable
2. `~/.aiss/udl_api_key` file (auto-generated on first Python startup, 0600 perms)
3. In-memory generation (fallback)

The Node.js agent reads the same key and includes it in all proxy calls.
To set a custom key: uncomment `AISS_UDL_API_KEY` in `.env` and set your value.
