import com.google.gson.*;
import com.healthmarketscience.jackcess.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/**
 * Fresh-create a Jet4 .MCP from seed-format JSON (same shape as
 * project_seed_336.json / database.ps1 read output):
 *   { Table: { fields:[{name,type,size,auto_increment}],
 *              indexes:[{name,primary,unique,columns:[...]}],
 *              rows:[{col: value | {binary: base64} | null}] } }
 * OLE DB type numbers: 3=LONG/COUNTER 4=SINGLE 11=YESNO 202=TEXT 203=MEMO 205=LONGBINARY.
 * Never opens/copies the sample .MCP: schema+rows come only from the JSON.
 * Usage: McgsJetAssembler <in.json> <out.mcp>   (creates + verifies by reopening)
 *        McgsJetAssembler dump <file.mcp>        (schema-only JSON to stdout)
 */
public class McgsJetAssembler {
  static DataType mapType(int t) {
    switch (t) {
      case 3: return DataType.LONG;
      case 4: return DataType.FLOAT;
      case 11: return DataType.BOOLEAN;
      case 202: return DataType.TEXT;
      case 203: return DataType.MEMO;
      case 205: return DataType.OLE;
      default: throw new IllegalArgumentException("unsupported OLE DB type " + t);
    }
  }
  static int unmapType(DataType t) {
    switch (t) {
      case LONG: return 3; case FLOAT: return 4; case BOOLEAN: return 11;
      case TEXT: return 202; case MEMO: return 203; case OLE: return 205;
      default: return -1;
    }
  }
  static Path baseDir;
  static Object convert(JsonElement v, int type) throws Exception {
    if (v == null || v.isJsonNull()) return null;
    switch (type) {
      case 3: return v.getAsInt();
      case 4: return v.getAsFloat();
      case 11: return v.getAsBoolean();
      case 202: case 203: return v.getAsString();
      case 205: {
        JsonObject o = v.getAsJsonObject();
        byte[] b;
        if (o.has("binary")) b = Base64.getDecoder().decode(o.get("binary").getAsString());
        else if (o.has("binary_file")) b = Files.readAllBytes(baseDir.resolve(o.get("binary_file").getAsString()));
        else throw new IllegalArgumentException("blob needs binary or binary_file, got " + o.keySet());
        if (o.has("sha256") && !sha(b).equals(o.get("sha256").getAsString()))
          throw new IllegalArgumentException("blob sha256 mismatch");
        return b;
      }
      default: throw new IllegalArgumentException("type " + type);
    }
  }
  static String sha(byte[] b) throws Exception {
    byte[] h = MessageDigest.getInstance("SHA-256").digest(b);
    StringBuilder s = new StringBuilder();
    for (byte x : h) s.append(String.format("%02x", x));
    return s.toString();
  }

  public static void main(String[] args) throws Exception {
    if (args[0].equals("dump")) { dump(Paths.get(args[1])); return; }
    if (args[0].equals("dumpfull")) { dumpFull(Paths.get(args[1]), Paths.get(args[2])); return; }
    Path in = Paths.get(args[0]), out = Paths.get(args[1]);
    baseDir = in.toAbsolutePath().getParent();
    JsonObject seed = JsonParser.parseString(Files.readString(in)).getAsJsonObject();
    if (Files.exists(out)) throw new IllegalStateException("output exists: " + out);

    try (Database db = new DatabaseBuilder(out)
            .setFileFormat(Database.FileFormat.V2000)
            .setCharset(StandardCharsets.UTF_16LE).create()) {
      for (Map.Entry<String, JsonElement> e : seed.entrySet()) {
        JsonObject def = e.getValue().getAsJsonObject();
        TableBuilder tb = new TableBuilder(e.getKey());
        for (JsonElement fe : def.getAsJsonArray("fields")) {
          JsonObject f = fe.getAsJsonObject();
          int type = f.get("type").getAsInt();
          ColumnBuilder cb = new ColumnBuilder(f.get("name").getAsString(), mapType(type));
          if (type == 202) cb.setLengthInUnits(Math.min(255, f.get("size").getAsInt()))
                             .setCompressedUnicode(true);
          if (type == 203) cb.setCompressedUnicode(true);
          if (f.get("auto_increment").getAsBoolean()) cb.setAutoNumber(true);
          tb.addColumn(cb);
        }
        for (JsonElement ie : def.getAsJsonArray("indexes")) {
          JsonObject ix = ie.getAsJsonObject();
          List<String> cols = new ArrayList<>();
          ix.getAsJsonArray("columns").forEach(c -> cols.add(c.getAsString()));
          IndexBuilder ib = new IndexBuilder(ix.get("name").getAsString())
              .addColumns(cols.toArray(new String[0]));
          if (ix.get("primary").getAsBoolean()) ib.setPrimaryKey();
          else if (ix.get("unique").getAsBoolean()) ib.setUnique();
          tb.addIndex(ib);
        }
        Table t = tb.toTable(db);
        t.setAllowAutoNumberInsert(true); // keep explicit recovered IDs incl. 0
        List<Object[]> rows = new ArrayList<>();
        for (JsonElement re : def.getAsJsonArray("rows")) {
          JsonObject r = re.getAsJsonObject();
          Object[] row = new Object[def.getAsJsonArray("fields").size()];
          int i = 0;
          for (JsonElement fe : def.getAsJsonArray("fields")) {
            JsonObject f = fe.getAsJsonObject();
            row[i++] = convert(r.get(f.get("name").getAsString()), f.get("type").getAsInt());
          }
          rows.add(row);
        }
        if (!rows.isEmpty()) t.addRows(rows);
        // Optional: advance autonumber counter past deleted IDs (insert+delete dummy),
        // so the editor does not reuse an ID that stale blobs may still reference.
        if (def.has("last_auto_number")) {
          int target = def.get("last_auto_number").getAsInt();
          int autoIdx = -1, maxId = Integer.MIN_VALUE;
          List<JsonElement> fs = new ArrayList<>(); def.getAsJsonArray("fields").forEach(fs::add);
          for (int i = 0; i < fs.size(); i++)
            if (fs.get(i).getAsJsonObject().get("auto_increment").getAsBoolean()) autoIdx = i;
          for (Object[] r : rows) if (r[autoIdx] instanceof Integer) maxId = Math.max(maxId, (Integer) r[autoIdx]);
          if (target > maxId) {
            Object[] dummy = new Object[fs.size()];
            for (int i = 0; i < fs.size(); i++) {
              JsonObject f = fs.get(i).getAsJsonObject();
              switch (f.get("type").getAsInt()) {
                case 3: dummy[i] = target; break;
                case 4: dummy[i] = 0f; break;
                case 11: dummy[i] = false; break;
                case 202: dummy[i] = "__dummy_" + target; break;
                default: dummy[i] = null;
              }
            }
            dummy[autoIdx] = target;
            t.addRow(dummy);
            for (Row r : t) if (Integer.valueOf(target).equals(r.getInt(fs.get(autoIdx).getAsJsonObject().get("name").getAsString()))) { t.deleteRow(r); break; }
            System.out.println("ADVANCED " + e.getKey() + " lastAutoNumber -> " + target);
          }
        }
        System.out.println("WROTE " + e.getKey() + " rows=" + rows.size());
      }
    }
    System.out.println("FILE " + out + " size=" + Files.size(out)
        + " sha256=" + sha(Files.readAllBytes(out)));
    verify(seed, out);
  }

  static void verify(JsonObject seed, Path out) throws Exception {
    int cells = 0, blobs = 0; long blobBytes = 0;
    try (Database db = new DatabaseBuilder(out).setReadOnly(true).open()) {
      if (!db.getTableNames().equals(seed.keySet()))
        throw new AssertionError("table set " + db.getTableNames() + " vs " + seed.keySet());
      for (Map.Entry<String, JsonElement> e : seed.entrySet()) {
        JsonObject def = e.getValue().getAsJsonObject();
        Table t = db.getTable(e.getKey());
        // schema
        List<JsonElement> fields = new ArrayList<>();
        def.getAsJsonArray("fields").forEach(fields::add);
        if (t.getColumnCount() != fields.size()) throw new AssertionError(e.getKey() + " colcount");
        for (int i = 0; i < fields.size(); i++) {
          JsonObject f = fields.get(i).getAsJsonObject();
          Column c = t.getColumns().get(i);
          if (!c.getName().equals(f.get("name").getAsString())
              || unmapType(c.getType()) != f.get("type").getAsInt()
              || c.isAutoNumber() != f.get("auto_increment").getAsBoolean())
            throw new AssertionError(e.getKey() + "." + c.getName() + " schema mismatch");
          if (f.get("type").getAsInt() == 202
              && c.getLength() != 2 * Math.min(255, f.get("size").getAsInt()))
            throw new AssertionError(e.getKey() + "." + c.getName() + " text length " + c.getLength());
        }
        Map<String, Index> idx = new HashMap<>();
        t.getIndexes().forEach(ix -> idx.put(ix.getName(), ix));
        for (JsonElement ie : def.getAsJsonArray("indexes")) {
          JsonObject ix = ie.getAsJsonObject();
          Index got = idx.get(ix.get("name").getAsString());
          if (got == null || got.isPrimaryKey() != ix.get("primary").getAsBoolean()
              || got.isUnique() != (ix.get("unique").getAsBoolean() || ix.get("primary").getAsBoolean()))
            throw new AssertionError(e.getKey() + " index " + ix.get("name"));
        }
        // rows: compare as multiset keyed by first column string form
        Map<String, Row> got = new HashMap<>();
        for (Row r : t) got.put(String.valueOf(r.get(t.getColumns().get(0).getName())), r);
        if (got.size() != def.getAsJsonArray("rows").size())
          throw new AssertionError(e.getKey() + " rowcount " + got.size());
        for (JsonElement re : def.getAsJsonArray("rows")) {
          JsonObject r = re.getAsJsonObject();
          String key = String.valueOf(convert(r.get(fields.get(0).getAsJsonObject()
              .get("name").getAsString()), fields.get(0).getAsJsonObject().get("type").getAsInt()));
          Row row = got.get(key);
          if (row == null) throw new AssertionError(e.getKey() + " missing key " + key);
          for (JsonElement fe : fields) {
            JsonObject f = fe.getAsJsonObject();
            int type = f.get("type").getAsInt();
            Object want = convert(r.get(f.get("name").getAsString()), type);
            Object have = row.get(f.get("name").getAsString());
            cells++;
            if (type == 205 && want != null) { blobs++; blobBytes += ((byte[]) want).length; }
            boolean ok;
            if (want == null) ok = (have == null) || (type == 11 && Boolean.FALSE.equals(have));
            else if (want instanceof byte[]) ok = Arrays.equals((byte[]) want, (byte[]) have);
            else if (want instanceof Float) ok = have instanceof Float
                && Float.floatToRawIntBits((Float) want) == Float.floatToRawIntBits((Float) have);
            else ok = want.equals(have);
            if (!ok) throw new AssertionError(e.getKey() + " key=" + key + " col="
                + f.get("name").getAsString() + " want=" + want + " have=" + have);
          }
        }
        System.out.println("VERIFIED " + e.getKey() + " rows=" + got.size());
      }
    }
    System.out.println("VERIFY OK cells=" + cells + " blobs=" + blobs + " blobBytes=" + blobBytes);
  }

  // Full dump in seed JSON shape (schema+indexes+all rows, blobs base64),
  // for rebuilding a project into a fresh Jet file.  Also reports whether
  // a Jet database password was present (length only, never the value).
  static void dumpFull(Path file, Path outJson) throws Exception {
    JsonObject root = new JsonObject();
    try (Database db = new DatabaseBuilder(file).setReadOnly(true).open()) {
      String pw = db.getDatabasePassword();
      System.err.println("jet_password_present=" + (pw != null && !pw.isEmpty()));
      for (String tn : db.getTableNames()) {
        Table t = db.getTable(tn);
        JsonObject def = new JsonObject();
        JsonArray fields = new JsonArray();
        for (Column c : t.getColumns()) {
          JsonObject f = new JsonObject();
          f.addProperty("name", c.getName());
          f.addProperty("type", unmapType(c.getType()));
          f.addProperty("size", c.getType() == DataType.TEXT ? c.getLength() / 2 : c.getLength());
          f.addProperty("auto_increment", c.isAutoNumber());
          fields.add(f);
        }
        def.add("fields", fields);
        JsonArray indexes = new JsonArray();
        for (Index ix : t.getIndexes()) {
          JsonObject o = new JsonObject();
          o.addProperty("name", ix.getName());
          o.addProperty("primary", ix.isPrimaryKey());
          o.addProperty("unique", ix.isUnique());
          JsonArray cols = new JsonArray();
          ix.getColumns().forEach(c -> cols.add(c.getName()));
          o.add("columns", cols);
          indexes.add(o);
        }
        def.add("indexes", indexes);
        JsonArray rows = new JsonArray();
        for (Row r : t) {
          JsonObject row = new JsonObject();
          for (Column c : t.getColumns()) {
            Object v = r.get(c.getName());
            if (v == null) row.add(c.getName(), JsonNull.INSTANCE);
            else if (v instanceof byte[]) {
              JsonObject b = new JsonObject();
              b.addProperty("binary", Base64.getEncoder().encodeToString((byte[]) v));
              row.add(c.getName(), b);
            } else if (v instanceof Number) row.addProperty(c.getName(), (Number) v);
            else if (v instanceof Boolean) row.addProperty(c.getName(), (Boolean) v);
            else row.addProperty(c.getName(), v.toString());
          }
          rows.add(row);
        }
        def.add("rows", rows);
        root.add(tn, def);
        System.err.println("DUMPED " + tn + " rows=" + rows.size());
      }
    }
    Files.writeString(outJson, new Gson().toJson(root));
  }

  static void dump(Path file) throws Exception {
    JsonObject root = new JsonObject();
    try (Database db = new DatabaseBuilder(file).setReadOnly(true).open()) {
      System.err.println("format=" + db.getFileFormat());
      for (String tn : new TreeSet<>(db.getTableNames())) {
        Table t = db.getTable(tn);
        JsonObject def = new JsonObject();
        JsonArray fields = new JsonArray();
        for (Column c : t.getColumns()) {
          JsonObject f = new JsonObject();
          f.addProperty("name", c.getName());
          f.addProperty("type", unmapType(c.getType()));
          f.addProperty("size", c.getType() == DataType.TEXT ? c.getLength() / 2 : c.getLength());
          f.addProperty("auto_increment", c.isAutoNumber());
          f.addProperty("compressed_unicode", c.isCompressedUnicode());
          fields.add(f);
        }
        def.add("fields", fields);
        JsonArray indexes = new JsonArray();
        for (Index ix : t.getIndexes()) {
          JsonObject o = new JsonObject();
          o.addProperty("name", ix.getName());
          o.addProperty("primary", ix.isPrimaryKey());
          o.addProperty("unique", ix.isUnique());
          JsonArray cols = new JsonArray();
          ix.getColumns().forEach(c -> cols.add(c.getName()));
          o.add("columns", cols);
          indexes.add(o);
        }
        def.add("indexes", indexes);
        def.addProperty("rows", t.getRowCount());
        root.add(tn, def);
      }
    }
    System.out.println(new GsonBuilder().setPrettyPrinting().create().toJson(root));
  }
}
