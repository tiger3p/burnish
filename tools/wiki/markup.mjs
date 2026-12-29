import wtf from "wtf_wikipedia";
import { Title } from "mediawiki-title";
import { readFileSync } from "node:fs";
const siteInfo = JSON.parse(
  readFileSync(new URL("./enwiki-siteinfo.json", import.meta.url)),
);
export function titleKey(text) {
  return Title.newFromText(text.normalize("NFC"), siteInfo).getPrefixedText();
}
function linkTitle(text) {
  try {
    return titleKey(text);
  } catch {
    return text;
  }
}
export function extract(page) {
  const doc = wtf(page.text);
  const links = doc
    .links()
    .filter((l) => l.type() === "internal")
    .map((l) => linkTitle(l.page().split("#")[0] || page.title));
  const categories = doc.categories().map((x) => linkTitle("Category:" + x));
  return {
    text: doc.text(),
    links: [...new Set(links)].sort(),
    categories: [...new Set(categories)].sort(),
    duplicates:
      links.length +
      categories.length -
      new Set(links).size -
      new Set(categories).size,
  };
}
