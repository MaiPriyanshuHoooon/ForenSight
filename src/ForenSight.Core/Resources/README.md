# Embedded report template

`template.html` is the single-file HTML report shell built by `src/report-template`
(Vite + `vite-plugin-singlefile`). It is embedded into `ForenSight.Core` (see the
`<EmbeddedResource>` entry in `ForenSight.Core.csproj`) and injected at scan time by
`ReportGenerator`, which replaces the one `__FORENSIGHT_DATA_JSON__` token with the
serialized scan payload (see `docs/manual/12-data-formats.md`).

The `.NET` build does **not** depend on npm. When the report front-end changes,
regenerate this file **manually**:

```sh
cd src/report-template
npm run build                      # -> dist/template.html (dist/ is gitignored)
cp dist/template.html ../ForenSight.Core/Resources/template.html
```

Then rebuild the solution and commit the updated `template.html` (this checked-in copy
is the build input; `dist/` itself is gitignored).
