# Other languages

The app is written in English. All that it says is here in Czech, French, German, Italian, Japanese, Polish, Spanish and Ukrainian, too, and
so is what the cameras' own app and the example device's say.

**A machine has made these translations, and no person has checked them.** Whoever is shown one is told so, in that language, and is one
tap away from English. A browser in one of these languages is only offered it. That goes on until people have checked all of a language.

`cs.tsv` … `uk.tsv` have a line for each sentence: in English, a tab, and in that language. `{1}` stands for what is only known when it is
said, and `<1>…</1>` for what is written otherwise, or `<1/>` for a name. In the other language they may be in another order.

`units.js` takes a page apart into sentences, `words.js` puts them into another language as they get onto it, before anybody sees them, and
back. The page itself knows nothing of that. `web/bootstrap/www/tongue.js` is where a language is chosen. An app of a device that has none of
its own can have this one's (`docs/protocols/app.md`, "In other languages").

In English everywhere are the settings of the iPhone app that are not part of the page, and what comes from elsewhere: names, and what
Tailscale, Google and Apple say.

## To check a language

Read its file, change what is not right, and say that you have:

```
npm install --no-save acorn
node tools/words/words.mjs --checked de "Anna Muster"          # all of it
node tools/words/words.mjs --checked de "Anna Muster" 1-200    # only these lines
```

That puts your name behind each line. A line that is changed afterwards counts as not checked. Once all of a language are, nobody is
warned any more.

## Something new to say

Write it in English in the page, and put it into all eight files. `node tools/words/words.mjs --left` lists what is missing, and CI does not
let a sentence through that is in none. Say things whole: what is put together from pieces cannot be said in every language.

The tests in Chrome find what that cannot see in the source: with `MISSED=<file>`, what was on a page during a test and is in no other
language is added to that file. Names that people gave are in there, too.
