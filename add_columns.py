from scanner.core.db import Database
from sqlalchemy import text
db = Database('scanner.db')
with db.session_factory() as session:
    session.execute(text('ALTER TABLE intel_research_notes ADD COLUMN evidence_ids TEXT DEFAULT "[]"'))
    session.execute(text('ALTER TABLE intel_research_notes ADD COLUMN reasoning_ids TEXT DEFAULT "[]"'))
    session.commit()
    print('Columns added successfully')