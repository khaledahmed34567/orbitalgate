"""Adds what a browser cannot print: bookmarks, tick boxes, language, reading direction and metadata."""
import json, sys
from pathlib import Path
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (ArrayObject, BooleanObject, DecodedStreamObject, DictionaryObject, FloatObject,
                           NameObject, NumberObject, TextStringObject)

src, out = Path(sys.argv[1]), Path(sys.argv[2])
N, F = NameObject, FloatObject


def look(writer, size, on):
    box = f"0.07 0.07 0.07 rg 0.66 0.85 0.72 RG 1.5 w 0.75 0.75 {size - 1.5} {size - 1.5} re B"
    tick = f" 2.6 w 1 J 1 j {size * .24} {size * .5} m {size * .43} {size * .28} l {size * .78} {size * .74} l S" if on else ""
    s = DecodedStreamObject()
    s.set_data((box + tick).encode())
    s.update({N("/Type"): N("/XObject"), N("/Subtype"): N("/Form"), N("/BBox"): ArrayObject([F(0), F(0), F(size), F(size)])})
    return writer._add_object(s)


for lang in ("en", "ar"):
    info = json.loads((src / f"guide-{lang}.json").read_text())
    w = PdfWriter(clone_from=PdfReader(src / f"guide-{lang}.raw.pdf"))
    assert len(w.pages) == len(info["pages"])
    for title, page in info["marks"]:
        w.add_outline_item(title, page)
    fields = ArrayObject()
    for i, (page, x, y, size) in enumerate(info["ticks"]):
        k, pg = 0.75, w.pages[page]
        top, s = float(pg.mediabox.height), size * k
        field = DictionaryObject({
            N("/Type"): N("/Annot"), N("/Subtype"): N("/Widget"), N("/FT"): N("/Btn"), N("/F"): NumberObject(4),
            N("/T"): TextStringObject(f"step{i + 1}"), N("/TU"): TextStringObject(f"Step {i + 1}" if lang == "en" else f"الخطوة {i + 1}"),
            N("/V"): N("/Off"), N("/AS"): N("/Off"), N("/P"): pg.indirect_reference,
            N("/Rect"): ArrayObject([F(x * k), F(top - y * k - s), F(x * k + s), F(top - y * k)]),
            N("/MK"): DictionaryObject({N("/CA"): TextStringObject("4")}),
            N("/AP"): DictionaryObject({N("/N"): DictionaryObject({N("/Yes"): look(w, s, True), N("/Off"): look(w, s, False)})}),
        })
        ref = w._add_object(field)
        fields.append(ref)
        pg.setdefault(N("/Annots"), ArrayObject()).get_object().append(ref)
    root = w._root_object
    root[N("/AcroForm")] = w._add_object(DictionaryObject({N("/Fields"): fields, N("/NeedAppearances"): BooleanObject(False)}))
    root[N("/Lang")] = TextStringObject(lang)
    root[N("/PageMode")] = N("/UseNone")
    root[N("/PageLayout")] = N("/SinglePage")
    view = DictionaryObject({N("/DisplayDocTitle"): BooleanObject(True), N("/FitWindow"): BooleanObject(True)})
    if lang == "ar":
        view[N("/Direction")] = N("/R2L")
    root[N("/ViewerPreferences")] = view
    w.add_metadata({"/Title": info["title"], "/Author": "Khaled Ahmed", "/Creator": "OrbitalGate", "/Producer": "OrbitalGate"})
    w.compress_identical_objects()
    w.write(out / f"orbitalgate-guide-{lang}.pdf")
    print(lang, len(w.pages), "pages,", (out / f"orbitalgate-guide-{lang}.pdf").stat().st_size // 1024, "KB")
