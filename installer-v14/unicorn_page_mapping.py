"""Map contiguous test-memory runs together; preserve existing mappings."""
def map_unmapped_pages(u,mapped,at,size):
 pages=[p for p in range(at&~4095,(at+size+4095)&~4095,4096) if p not in mapped]
 if not pages:return
 start=previous=pages[0]
 for page in pages[1:]:
  if page!=previous+4096:
   u.mem_map(start,previous+4096-start);start=page
  previous=page
 u.mem_map(start,previous+4096-start);mapped.update(pages)
