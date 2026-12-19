# Vendored asset: Chart.js

- **Package name:** `chart.js`
- **Exact version:** `4.6.2` (confirmed by the `Chart.js v4.6.2` header in `chart.umd.min.js`)
- **Source URL:** `https://registry.npmjs.org/chart.js/-/chart.js-4.6.2.tgz`
  (downloaded with `npm pack chart.js@4.6.2`; file extracted from `package/dist/chart.umd.min.js`)
- **Upstream project:** https://www.chartjs.org
- **File:** `chart.umd.min.js`
- **SHA-256:** `3f288f4f26882c26b58931fb586a9b4f30370b5de38d69dc005b0bd05b08e113`
- **License:** MIT; verbatim copy in `chart.js.LICENSE.txt`

## How to update

1. Pick a pinned stable 4.x version and download it with
   `npm pack chart.js@<version>`.
2. Extract `package/dist/chart.umd.min.js` and `package/LICENSE.md` from the
   tarball. Replace `chart.umd.min.js` and `chart.js.LICENSE.txt` verbatim;
   do not edit the JavaScript file.
3. Recompute `sha256sum chart.umd.min.js` and update the version and SHA-256
   above. Confirm the version string in the file header matches.
4. Run the test suite (`tests/test_third_party_assets.py` in particular) and
   verify the chart pages still load the local vendor script.
