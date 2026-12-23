# Design notes

The website and the console share one look. Its colours are at the top of `site.css` and `demo/console.css`.

- **Colours.** Deep garnet `#3b0f19` stands behind the head of a page, the bar of the console and the footer, and garnet `#6a1228` marks what can be pressed and what was found. Everything that is read lies on white or on paper `#f6f5f3`, in ink `#161211`. Red, amber and green are kept for scores. The dark theme of the console is a neutral warm black with a sand accent.
- **Type.** Fira Sans for English and Noto Sans Arabic for Arabic, in two weights. Domain names are set in Fira Mono, where l, 1 and I differ and the dot stands in the middle. The files are in `demo/fonts` under the SIL Open Font License.
- **The page about the tool** (`about/`) follows one invented alert from the log to the takedown: four days on a line, then six stations with who acts and what is written in the record.
- **Arabic** runs right to left, and domain names stay left to right inside the sentence.
- **Numbers** come from `demo/feed/summary.json` and `demo/feed/latest.json`. The example names are made up, and the page says so.
- **Photograph.** The Museum of Islamic Art, Doha, by Mohamod Fasil, CC BY 2.0, via Wikimedia Commons. The record is in `assets/credits.json`.
