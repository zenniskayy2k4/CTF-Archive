from pypdf import PdfReader
from pypdf.generic import IndirectObject

pdf = PdfReader("archive_record_414.pdf")

obj_stream = IndirectObject(1, 0, pdf).get_object()
print(obj_stream.get_data().decode("latin-1"))