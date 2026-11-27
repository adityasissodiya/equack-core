// MuPDF (mutool run) script: redact the text inside the given rectangles of page 1.
// usage: mutool run redact.js IN OUT x0 y0 x1 y1 [x0 y0 x1 y1 ...]
var a = scriptArgs;
var doc = Document.openDocument(a[0]);
var page = doc.loadPage(0);
print("bounds " + page.getBounds());
for (var i = 2; i + 3 < a.length; i += 4) {
  var r = [Number(a[i]), Number(a[i+1]), Number(a[i+2]), Number(a[i+3])];
  var annot = page.createAnnotation("Redact");
  annot.setRect(r);
  annot.update();
  print("redact " + r);
}
page.applyRedactions(false, 0);
doc.save(a[1], "garbage,compress");
