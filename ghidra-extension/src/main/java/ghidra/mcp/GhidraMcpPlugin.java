package ghidra.mcp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import ghidra.app.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.services.ProgramManager;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Local, loopback-only HTTP boundary between Ghidra and an MCP bridge. */
@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = "Ghidra MCP",
    category = PluginCategoryNames.COMMON,
    shortDescription = "Ghidra MCP HTTP bridge",
    description = "Exposes a versioned local API for MCP clients."
)
public class GhidraMcpPlugin extends Plugin {
    private static final int DEFAULT_PORT = 8080;
    private static final Pattern VALUE = Pattern.compile("\\\"([a-zA-Z0-9_]+)\\\"\\s*:\\s*\\\"((?:\\\\.|[^\\\"])*)\\\"");
    private HttpServer server;

    public GhidraMcpPlugin(PluginTool tool) {
        super(tool);
    }

    @Override
    protected void init() throws Exception {
        super.init();
        startServer(Integer.parseInt(System.getProperty("ghidra.mcp.port", String.valueOf(DEFAULT_PORT))));
    }

    private void startServer(int port) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/api/v1/health", this::health);
        server.createContext("/api/v1/operations", this::operation);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
    }

    @Override
    public void dispose() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
        super.dispose();
    }

    private void health(HttpExchange exchange) throws IOException {
        reply(exchange, 200, "{\"ok\":true,\"service\":\"ghidra-mcp\",\"api_version\":\"v1\"}");
    }

    private void operation(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            reply(exchange, 405, "{\"error\":\"method_not_allowed\"}");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        String operation = path.substring(path.lastIndexOf('/') + 1);
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        try {
            String result = dispatch(operation, body);
            reply(exchange, 200, result);
        } catch (IllegalArgumentException e) {
            reply(exchange, 400, error(e.getMessage()));
        } catch (Exception e) {
            reply(exchange, 500, error(e.getClass().getSimpleName() + ": " + e.getMessage()));
        }
    }

    private String dispatch(String operation, String body) throws Exception {
        Program program = activeProgram();
        switch (operation) {
            case "program_info": return programInfo(program);
            case "list_functions": return listFunctions(program, intValue(body, "limit", 100), intValue(body, "offset", 0));
            case "get_function": return functionDetails(program, address(body, program));
            case "decompile": return decompile(program, address(body, program));
            case "disassemble": return disassemble(program, address(body, program), intValue(body, "lines", 40));
            case "list_symbols": return listSymbols(program, intValue(body, "limit", 100), intValue(body, "offset", 0));
            case "list_imports": return listSymbols(program, intValue(body, "limit", 100), intValue(body, "offset", 0));
            case "list_exports": return listSymbols(program, intValue(body, "limit", 100), intValue(body, "offset", 0));
            case "search_strings": return searchStrings(program, stringValue(body, "query"), intValue(body, "limit", 100));
            case "xrefs_to": return references(program, address(body, program), true, intValue(body, "limit", 100));
            case "xrefs_from": return references(program, address(body, program), false, intValue(body, "limit", 100));
            case "rename": return rename(program, address(body, program), stringValue(body, "name"));
            case "set_comment": return comment(program, address(body, program), stringValue(body, "comment"), booleanValue(body, "plate", false));
            default: throw new IllegalArgumentException("unknown operation: " + operation);
        }
    }

    private Program activeProgram() {
        ProgramManager manager = tool.getService(ProgramManager.class);
        if (manager == null || manager.getCurrentProgram() == null) {
            throw new IllegalArgumentException("No active program is open in Ghidra");
        }
        return manager.getCurrentProgram();
    }

    private String programInfo(Program p) {
        return "{\"name\":" + quote(p.getName()) + ",\"language\":" + quote(p.getLanguageID().toString()) +
            ",\"compiler\":" + quote(p.getCompilerSpec().getCompilerSpecID().toString()) +
            ",\"image_base\":" + quote(p.getImageBase().toString()) + "}";
    }

    private String listFunctions(Program p, int limit, int offset) {
        List<String> values = new ArrayList<>();
        int index = 0;
        FunctionIterator it = p.getFunctionManager().getFunctions(true);
        while (it.hasNext() && values.size() < limit) {
            Function f = it.next();
            if (index++ < offset) continue;
            values.add("{\"name\":" + quote(f.getName()) + ",\"address\":" + quote(f.getEntryPoint().toString()) + "}");
        }
        return "{\"items\":[" + String.join(",", values) + "]}";
    }

    private String functionDetails(Program p, Address a) {
        Function f = p.getFunctionManager().getFunctionContaining(a);
        if (f == null) throw new IllegalArgumentException("No function contains " + a);
        return "{\"name\":" + quote(f.getName()) + ",\"address\":" + quote(f.getEntryPoint().toString()) +
            ",\"signature\":" + quote(f.getPrototypeString(false, false)) + "}";
    }

    private String decompile(Program p, Address a) {
        Function f = p.getFunctionManager().getFunctionContaining(a);
        if (f == null) throw new IllegalArgumentException("No function contains " + a);
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(p);
        try {
            DecompileResults result = decompiler.decompileFunction(f, 30, TaskMonitor.DUMMY);
            if (!result.decompileCompleted()) throw new IllegalArgumentException(result.getErrorMessage());
            return "{\"function\":" + quote(f.getName()) + ",\"code\":" + quote(result.getDecompiledFunction().getC()) + "}";
        } finally {
            decompiler.dispose();
        }
    }

    private String disassemble(Program p, Address a, int lines) {
        List<String> values = new ArrayList<>();
        Instruction instruction = p.getListing().getInstructionAt(a);
        while (instruction != null && values.size() < lines) {
            values.add("{\"address\":" + quote(instruction.getAddress().toString()) + ",\"text\":" + quote(instruction.toString()) + "}");
            instruction = instruction.getNext();
        }
        return "{\"items\":[" + String.join(",", values) + "]}";
    }

    private String listSymbols(Program p, int limit, int offset) {
        List<String> values = new ArrayList<>();
        int index = 0;
        SymbolIterator it = p.getSymbolTable().getAllSymbols(true);
        while (it.hasNext() && values.size() < limit) {
            Symbol s = it.next();
            if (index++ < offset) continue;
            values.add("{\"name\":" + quote(s.getName()) + ",\"address\":" + quote(s.getAddress().toString()) + "}");
        }
        return "{\"items\":[" + String.join(",", values) + "]}";
    }

    private String searchStrings(Program p, String query, int limit) {
        List<String> values = new ArrayList<>();
        var iterator = p.getListing().getDefinedData(true);
        while (iterator.hasNext() && values.size() < limit) {
            var data = iterator.next();
            Object value = data.getValue();
            if (value != null && value.toString().toLowerCase().contains(query.toLowerCase())) {
                values.add("{\"address\":" + quote(data.getAddress().toString()) + ",\"value\":" + quote(value.toString()) + "}");
            }
        }
        return "{\"items\":[" + String.join(",", values) + "]}";
    }

    private String references(Program p, Address a, boolean to, int limit) {
        List<String> values = new ArrayList<>();
        Reference[] refs = to ? p.getReferenceManager().getReferencesTo(a) : p.getReferenceManager().getReferencesFrom(a);
        for (int i = 0; i < refs.length && values.size() < limit; i++) {
            Reference r = refs[i];
            values.add("{\"from\":" + quote(r.getFromAddress().toString()) + ",\"to\":" + quote(r.getToAddress().toString()) +
                ",\"type\":" + quote(r.getReferenceType().getName()) + "}");
        }
        return "{\"items\":[" + String.join(",", values) + "]}";
    }

    private String rename(Program p, Address a, String name) {
        int tx = p.startTransaction("MCP rename");
        boolean success = false;
        try {
            Function f = p.getFunctionManager().getFunctionContaining(a);
            if (f != null) f.setName(name, SourceType.USER_DEFINED);
            else if (!p.getSymbolTable().getSymbols(a).hasNext()) throw new IllegalArgumentException("No symbol at " + a);
            else p.getSymbolTable().getPrimarySymbol(a).setName(name, SourceType.USER_DEFINED);
            success = true;
            return "{\"ok\":true,\"address\":" + quote(a.toString()) + ",\"name\":" + quote(name) + "}";
        } finally { p.endTransaction(tx, success); }
    }

    private String comment(Program p, Address a, String text, boolean plate) {
        int tx = p.startTransaction("MCP comment");
        boolean success = false;
        try {
            CodeUnit unit = p.getListing().getCodeUnitAt(a);
            if (unit == null) throw new IllegalArgumentException("No code unit at " + a);
            unit.setComment(plate ? CodeUnit.PLATE_COMMENT : CodeUnit.EOL_COMMENT, text);
            success = true;
            return "{\"ok\":true,\"address\":" + quote(a.toString()) + "}";
        } finally { p.endTransaction(tx, success); }
    }

    private Address address(String body, Program p) { return p.getAddressFactory().getAddress(stringValue(body, "address")); }
    private static String stringValue(String body, String key) { Matcher m = VALUE.matcher(body); while (m.find()) if (m.group(1).equals(key)) return m.group(2).replace("\\\"", "\""); throw new IllegalArgumentException("Missing field: " + key); }
    private static int intValue(String body, String key, int fallback) { String value; try { value = stringValue(body, key); } catch (IllegalArgumentException e) { Matcher m = Pattern.compile("\\\"" + key + "\\\"\\s*:\\s*(\\d+)").matcher(body); return m.find() ? Integer.parseInt(m.group(1)) : fallback; } return Integer.parseInt(value); }
    private static boolean booleanValue(String body, String key, boolean fallback) { Matcher m = Pattern.compile("\\\"" + key + "\\\"\\s*:\\s*(true|false)").matcher(body); return m.find() ? Boolean.parseBoolean(m.group(1)) : fallback; }
    private static String quote(String value) { return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\""; }
    private static String error(String message) { return "{\"error\":" + quote(message == null ? "unknown error" : message) + "}"; }
    private static void reply(HttpExchange exchange, int status, String body) throws IOException { byte[] bytes = body.getBytes(StandardCharsets.UTF_8); exchange.getResponseHeaders().set("Content-Type", "application/json"); exchange.sendResponseHeaders(status, bytes.length); try (OutputStream out = exchange.getResponseBody()) { out.write(bytes); } }
}
