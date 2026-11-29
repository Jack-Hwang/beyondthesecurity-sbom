-- SBLO Model DB - the Sparx EA 94-table model schema adapted for supply-chain SBOM
-- (EA REA R1 PART 2: t_object/t_attribute/t_operation/t_connector/t_diagram core +
--  replication 3-pattern _original/_replica + model/view separation t_diagramobjects +
--  security sec* 1-grade tables. SQLite engine — the deliberate choice over .eap JET.)

-- ── core: objects ──
CREATE TABLE IF NOT EXISTS t_object (
  Object_ID    INTEGER PRIMARY KEY,
  Name         TEXT NOT NULL DEFAULT '',
  Alias        TEXT DEFAULT '',
  Note         TEXT DEFAULT '',
  Type         TEXT NOT NULL DEFAULT 'Component',  -- Component|Interface|Service|Library|Module
  Stereotype   TEXT DEFAULT '',
  Package_ID   INTEGER REFERENCES t_package(Package_ID),
  ParentID     INTEGER REFERENCES t_object(Object_ID),
  Classifier   TEXT DEFAULT '',
  Status       TEXT DEFAULT 'Approved',
  Version      TEXT DEFAULT '1.0',
  GenType      TEXT DEFAULT 'None',
  GenFile      TEXT DEFAULT '',
 Phase         TEXT DEFAULT '1.0',
  Visibility   TEXT DEFAULT 'Public',
  BackColor    INTEGER DEFAULT 16777215,
  Language     TEXT DEFAULT 'C++',
  Scope        TEXT DEFAULT 'Public',
  Abstract     TEXT DEFAULT '0',
  Modified     TEXT DEFAULT (datetime('now')),
  Created      TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS t_attribute (
  Object_ID    INTEGER REFERENCES t_object(Object_ID),
  Attribute_ID INTEGER PRIMARY KEY,
  Name         TEXT NOT NULL DEFAULT '',
  Note         TEXT DEFAULT '',
  Type         TEXT DEFAULT 'int',
  Stereotype   TEXT DEFAULT '',
  Default_     TEXT DEFAULT '',
  LowerBound   TEXT DEFAULT '0',
  UpperBound   TEXT DEFAULT '1',
  Visibility   TEXT DEFAULT 'Public',
  Static       TEXT DEFAULT '0',
  Pos          INTEGER DEFAULT 0,
  Containment  TEXT DEFAULT 'Public'
);

CREATE TABLE IF NOT EXISTS t_operation (
  Object_ID    INTEGER REFERENCES t_object(Object_ID),
  Operation_ID INTEGER PRIMARY KEY,
  Name         TEXT NOT NULL DEFAULT '',
  Note         TEXT DEFAULT '',
  Stereotype   TEXT DEFAULT '',
  Visibility   TEXT DEFAULT 'Public',
  Static       TEXT DEFAULT '0',
  Type         TEXT DEFAULT 'void',
  Pos          INTEGER DEFAULT 0,
  Code         TEXT DEFAULT '',
  IsAbstract   TEXT DEFAULT '0'
);

CREATE TABLE IF NOT EXISTS t_operationparams (
  Operation_ID INTEGER REFERENCES t_operation(Operation_ID),
  Name         TEXT NOT NULL DEFAULT '',
  Type         TEXT DEFAULT 'int',
  Default_     TEXT DEFAULT '',
  Pos          INTEGER DEFAULT 0,
  Kind         TEXT DEFAULT 'in'
);

-- ── core: connectors (dependency, generalisation, composition, association...) ──
CREATE TABLE IF NOT EXISTS t_connector (
  Connector_ID INTEGER PRIMARY KEY,
  Name         TEXT DEFAULT '',
  Connector_Type TEXT NOT NULL DEFAULT 'Dependency',
  Subtype      TEXT DEFAULT 'Unknown',
  Start_Object_ID INTEGER REFERENCES t_object(Object_ID),
  End_Object_ID   INTEGER REFERENCES t_object(Object_ID),
  SupplierRefs TEXT DEFAULT '',
  SourceHide   TEXT DEFAULT '0',
  DestHide     TEXT DEFAULT '0',
  Direction    TEXT DEFAULT 'Source -> Destination',
  Trace        TEXT DEFAULT '0',
  SrcAgg       INTEGER DEFAULT 0,      -- 0=None 1=Shared 2=Composite
  DestAgg      INTEGER DEFAULT 0,
  TopStart     INTEGER DEFAULT 0,
  BottomStart  INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS t_connectortag (
  Connector_ID INTEGER REFERENCES t_connector(Connector_ID),
  Property     TEXT NOT NULL,
  VALUE        TEXT DEFAULT '',
  NOTES        TEXT DEFAULT ''
);

-- ── core: packages (hierarchical model organisation) ──
CREATE TABLE IF NOT EXISTS t_package (
  Package_ID  INTEGER PRIMARY KEY,
  Name        TEXT NOT NULL DEFAULT '',
  Parent_ID   INTEGER REFERENCES t_package(Package_ID),
  Namespace   TEXT DEFAULT '',
  Notes       TEXT DEFAULT '',
  Version     TEXT DEFAULT '1.0',
  Created     TEXT DEFAULT (datetime('now')),
  Modified    TEXT DEFAULT (datetime('now')),
  PackageProperties TEXT DEFAULT ''
);

-- ── diagrams: model/view separation ──
CREATE TABLE IF NOT EXISTS t_diagram (
  Diagram_ID   INTEGER PRIMARY KEY,
  Name         TEXT NOT NULL DEFAULT '',
  Diagram_Type TEXT NOT NULL DEFAULT 'Class',
  Package_ID   INTEGER REFERENCES t_package(Package_ID),
  Notes        TEXT DEFAULT '',
  ShowDetails  INTEGER DEFAULT 1,
  Scale        INTEGER DEFAULT 100,
  PageX        INTEGER DEFAULT 0,
  PageY        INTEGER DEFAULT 0,
  Modified     TEXT DEFAULT (datetime('now')),
  Created      TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS t_diagramobjects (
  Diagram_Object INTEGER PRIMARY KEY,
  Diagram_ID    INTEGER NOT NULL REFERENCES t_diagram(Diagram_ID),
  Object_ID     INTEGER NOT NULL REFERENCES t_object(Object_ID),
  RectTop       INTEGER DEFAULT -1,
  RectLeft      INTEGER DEFAULT -1,
  RectRight     INTEGER DEFAULT -1,
  RectBottom    INTEGER DEFAULT -1,
  Sequence      INTEGER DEFAULT 0,
  Instance_ID   INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS t_diagramlinks (
  DiagramID  INTEGER REFERENCES t_diagram(Diagram_ID),
  ConnectorID INTEGER REFERENCES t_connector(Connector_ID),
  Geometry   TEXT DEFAULT '',
  Instance_ID INTEGER DEFAULT 0,
  RectTop    INTEGER DEFAULT -1,
  RectLeft   INTEGER DEFAULT -1,
  RectRight  INTEGER DEFAULT -1,
  RectBottom INTEGER DEFAULT -1
);

-- ── requirements & quality ──
CREATE TABLE IF NOT EXISTS t_objectrequires (
  Requirement_ID INTEGER PRIMARY KEY,
  Object_ID    INTEGER REFERENCES t_object(Object_ID),
  Name         TEXT NOT NULL DEFAULT '',
  Status       TEXT DEFAULT 'Proposed',
  Notes        TEXT DEFAULT '',
  Stable       TEXT DEFAULT '1',
  Type         TEXT DEFAULT 'Functional'
);

CREATE TABLE IF NOT EXISTS t_objecttests (
  Object_ID    INTEGER REFERENCES t_object(Object_ID),
  TestClass    TEXT DEFAULT 'Unit',
  Status       TEXT DEFAULT 'Not Run',
  DateRun      TEXT,
  Notes        TEXT DEFAULT '',
  Input        TEXT DEFAULT '',
  AcceptanceCriteria TEXT DEFAULT '',
  Results      TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS t_objectproblems (
  Object_ID    INTEGER REFERENCES t_object(Object_ID),
  Problem      TEXT NOT NULL DEFAULT '',
  ProblemType  TEXT DEFAULT 'Defect',
  Notes        TEXT DEFAULT '',
  Status       TEXT DEFAULT 'Open',
  DateReported TEXT DEFAULT (datetime('now')),
  Resolved     TEXT DEFAULT '0',
  Resolution   TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS t_objecttrx (
  Object_ID    INTEGER REFERENCES t_object(Object_ID),
  TrxType      TEXT DEFAULT 'Checkout',
  TrxDate      TEXT DEFAULT (datetime('now')),
  Notes        TEXT DEFAULT '',
  Owner        TEXT DEFAULT ''
);

-- ── security (EA's sec* 7 tables — repository security as schema 1-grade) ──
CREATE TABLE IF NOT EXISTS sec_groups (Group_ID INTEGER PRIMARY KEY, Name TEXT NOT NULL, Description TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sec_users (User_ID INTEGER PRIMARY KEY, Name TEXT NOT NULL, Ttl TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sec_user_group (User_ID INTEGER, Group_ID INTEGER, PRIMARY KEY(User_ID, Group_ID));
CREATE TABLE IF NOT EXISTS sec_permissions (Permission_ID INTEGER PRIMARY KEY, Name TEXT NOT NULL, Description TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sec_group_perm (Group_ID INTEGER, Permission_ID INTEGER, PRIMARY KEY(Group_ID, Permission_ID));
CREATE TABLE IF NOT EXISTS sec_locks (Entity_Type TEXT, Entity_ID INTEGER, User_ID INTEGER, Perm TEXT DEFAULT 'RO', PRIMARY KEY(Entity_Type, Entity_ID, User_ID));
CREATE TABLE IF NOT EXISTS sec_policies (Policy_ID INTEGER PRIMARY KEY, Name TEXT NOT NULL, Enforce TEXT DEFAULT '0', Description TEXT DEFAULT '');

-- ── stereotypes (UML profile data) ──
CREATE TABLE IF NOT EXISTS t_stereotypes (
  Stereotype_ID INTEGER PRIMARY KEY,
  Name         TEXT NOT NULL,
  AppliesTo    TEXT NOT NULL DEFAULT 'Entity',
  Description  TEXT DEFAULT '',
  Profile      TEXT DEFAULT 'UML_Standard'
);

CREATE TABLE IF NOT EXISTS t_taggedvalue (
  Element_ID  INTEGER,
  Property    TEXT NOT NULL,
  VALUE       TEXT DEFAULT '',
  NOTES       TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS t_datatypes (
  Type_ID     INTEGER PRIMARY KEY,
  DatatypeName TEXT NOT NULL,
  Description TEXT DEFAULT ''
);

-- ── replication 3-pattern (model diff/merge at the SCHEMA level) ──
CREATE TABLE IF NOT EXISTS t_object_original (
  Object_ID INTEGER PRIMARY KEY, Name TEXT, Type TEXT, Version TEXT, Modified TEXT
);
CREATE TABLE IF NOT EXISTS t_object_replica (
  Object_ID INTEGER PRIMARY KEY, Name TEXT, Type TEXT, Version TEXT, Modified TEXT
);
CREATE TABLE IF NOT EXISTS t_connector_original (
  Connector_ID INTEGER PRIMARY KEY, Connector_Type TEXT, Start_Object_ID INTEGER, End_Object_ID INTEGER
);
CREATE TABLE IF NOT EXISTS t_connector_replica (
  Connector_ID INTEGER PRIMARY KEY, Connector_Type TEXT, Start_Object_ID INTEGER, End_Object_ID INTEGER
);

CREATE TABLE IF NOT EXISTS replication_log (
  ts TEXT DEFAULT (datetime('now')),
  action TEXT NOT NULL,             -- 'snapshot' | 'restore' | 'diff'
  diff_added INTEGER DEFAULT 0,
  diff_removed INTEGER DEFAULT 0,
  diff_changed INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_objects_pkg ON t_object(Package_ID);
CREATE INDEX IF NOT EXISTS idx_attrs_obj ON t_attribute(Object_ID);
CREATE INDEX IF NOT EXISTS idx_ops_obj ON t_operation(Object_ID);
CREATE INDEX IF NOT EXISTS idx_conn_start ON t_connector(Start_Object_ID);
CREATE INDEX IF NOT EXISTS idx_conn_end ON t_connector(End_Object_ID);
CREATE INDEX IF NOT EXISTS idx_diag_obj ON t_diagramobjects(Diagram_ID, Object_ID);
