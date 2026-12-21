# age: age file encryption in Zig. `just --list` shows the recipes.
# AGENTS.md holds the working conventions.

[private]
default:
    @just --list

[doc("Unit tests, the C2SP age test vectors, and the guide's examples")]
[group("test")]
test:
    zig build test --summary all

[doc("Lint Zig, Nix, Markdown, the workflows, and this justfile: ziglint, baskingspot-lint, ziglint fmt, nix fmt, oxfmt, actionlint, zizmor, and just --fmt")]
[group("lint")]
lint:
    ziglint
    baskingspot-lint src docs/examples
    ziglint fmt --check src docs/examples build.zig
    nix fmt -- --ci
    oxfmt --check README.md AGENTS.md CHANGELOG.md docs/content docs/config.toml wrangler.jsonc .github
    actionlint
    zizmor .
    just --fmt --check

[doc("Format everything lint checks")]
[group("lint")]
fmt:
    ziglint fmt src docs/examples build.zig
    nix fmt
    oxfmt README.md AGENTS.md CHANGELOG.md docs/content docs/config.toml wrangler.jsonc .github
    just --fmt

# The API reference data. docgen comes from the baskingspot flake's docs shell,
# so this is not a Zig build dependency.
[private]
api:
    docgen --root src/root.zig --title age --repo-url https://github.com/baskingspot/age --rev main --format json --out docs/data

[doc("Build the site into zig-out/site/age/: the guide (Zola, from docs/) and the docgen JSON rendered by the theme api.html")]
[group("docs")]
doc: api
    baskingspot-docs build age

[doc("Edit the guide with live reload (http://127.0.0.1:1111), API reference included")]
[group("docs")]
guide: api
    baskingspot-docs serve age

[doc("Deploy the rendered site to Cloudflare as an assets-only Worker (config in wrangler.jsonc). Needs CLOUDFLARE_API_TOKEN in the environment, plus CLOUDFLARE_ACCOUNT_ID if the token sees more than one account")]
[group("docs")]
doc-deploy: doc
    wrangler deploy

[doc("Everything CI runs: the tests, the lint, and the docs build")]
[group("ci")]
ci: test lint doc
