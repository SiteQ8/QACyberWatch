# Design notes

The website and the console share one look. Its colours are at the top of `site.css` and `demo/console.css`.

- **Colours.** Maroon `#8a1538` for the fields that carry a title or the console, `#4a0a1e` for the header and the footer, paper `#f2f1ee` and white for everything that is read, ink `#15110f` for text. Red, amber and green are kept for scores.
- **The serrated edge** of the flag marks where maroon meets paper, and one side of the sheet with the check, as in the logo. It is used nowhere else.
- **Type.** Alexandria for Arabic and English, from `demo/fonts` under the SIL Open Font License. Domain names are set in the monospace face of the system.
- **Arabic** runs right to left, and domain names stay left to right inside the sentence.
- **Numbers** come from `demo/feed/summary.json` and `demo/feed/latest.json`. The example names are made up, and the page says so.
- **Photograph.** The Museum of Islamic Art, Doha, by Mohamod Fasil, CC BY 2.0, via Wikimedia Commons. The record is in `assets/credits.json`.
