package com.nexkey;

import com.fasterxml.jackson.databind.*;
import jakarta.persistence.*;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.http.*;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.*;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingRequestWrapper;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.math.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

// ---------- Entities ----------
@Entity @Table(name = "agent")
class Agent {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(unique = true, nullable = false) public String username;
    @Column(name = "password_hash", nullable = false) public String passwordHash;
    public String name;
    public BigDecimal balance = BigDecimal.ZERO;
    public BigDecimal discount = BigDecimal.ONE;
    public String status = "ENABLED";
    @Column(name = "created_at") public Instant createdAt = Instant.now();
}
@Entity @Table(name = "card_package")
class CardPackage {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    public String name;
    @Column(name = "card_type") public String cardType;
    @Column(name = "duration_days") public int durationDays;
    public BigDecimal price;
    public String status = "ENABLED";
    @Column(name = "created_at") public Instant createdAt = Instant.now();
}
@Entity @Table(name = "orders")
class OrderRecord {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "order_no", unique = true) public String orderNo;
    @Column(name = "agent_id") public Long agentId;
    @Column(name = "package_id") public Long packageId;
    public int quantity;
    @Column(name = "unit_price") public BigDecimal unitPrice;
    @Column(name = "total_amount") public BigDecimal totalAmount;
    public String status = "PAID";
    @Column(name = "created_at") public Instant createdAt = Instant.now();
}
@Entity @Table(name = "operation_log")
class OperationLog {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    public String operator;
    public String action;
    public String detail;
    @Column(name = "created_at") public Instant createdAt = Instant.now();
}
interface AgentRepo extends JpaRepository<Agent, Long> { Optional<Agent> findByUsername(String u); }
interface PackageRepo extends JpaRepository<CardPackage, Long> {}
interface OrderRepo extends JpaRepository<OrderRecord, Long> { List<OrderRecord> findAllByOrderByIdDesc(); }
interface OpLogRepo extends JpaRepository<OperationLog, Long> { List<OperationLog> findTop100ByOrderByIdDesc(); }

@Component
class OpLogger {
    private final OpLogRepo repo;
    OpLogger(OpLogRepo r) { repo = r; }
    void log(String operator, String action, String detail) {
        OperationLog l = new OperationLog();
        l.operator = operator; l.action = action; l.detail = detail; repo.save(l);
    }
}

// ---------- API signature anti-abuse for public endpoints ----------
@Component @Order(Ordered.HIGHEST_PRECEDENCE)
class ApiSignFilter extends OncePerRequestFilter {
    @Value("${nexkey.api-sign-enabled:true}") boolean enabled;
    @Value("${nexkey.app-secret:nexkey-app-secret-change-me}") String secret;
    private final Map<String, Long> nonces = new ConcurrentHashMap<>();
    private final ObjectMapper mapper = new ObjectMapper();

    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (!enabled || !req.getRequestURI().startsWith("/api/public/")) { chain.doFilter(req, res); return; }
        ContentCachingRequestWrapper wrapped = new ContentCachingRequestWrapper(req);
        // read body by letting downstream consume; we need it now, so read input stream via wrapper cache trick:
        byte[] body = wrapped.getInputStream().readAllBytes();
        String ts = req.getHeader("X-Timestamp"), nonce = req.getHeader("X-Nonce"), sign = req.getHeader("X-Sign");
        String error = null;
        if (ts == null || nonce == null || sign == null) error = "缺少签名头 X-Timestamp/X-Nonce/X-Sign";
        else {
            long t;
            try { t = Long.parseLong(ts); } catch (Exception e) { t = 0; }
            if (Math.abs(System.currentTimeMillis() / 1000 - t) > 300) error = "时间戳过期";
            else if (nonces.putIfAbsent(nonce, t) != null) error = "nonce 重放";
            else {
                try {
                    JsonNode node = mapper.readTree(body);
                    String code = node.path("code").asText(""), machine = node.path("machineCode").asText("");
                    String expect = hmac(secret, ts + nonce + code + machine);
                    if (!expect.equalsIgnoreCase(sign)) error = "签名错误";
                } catch (Exception e) { error = "签名校验失败"; }
            }
        }
        // purge old nonces
        long now = System.currentTimeMillis() / 1000;
        nonces.entrySet().removeIf(e -> now - e.getValue() > 600);
        if (error != null) {
            res.setStatus(403); res.setContentType("application/json;charset=UTF-8");
            res.getWriter().write("{\"code\":403,\"message\":\"" + error + "\"}"); return;
        }
        // replay body downstream
        HttpServletRequest replay = new HttpServletRequestWrapper(wrapped) {
            public ServletInputStream getInputStream() {
                java.io.ByteArrayInputStream bais = new java.io.ByteArrayInputStream(body);
                return new ServletInputStream() {
                    public int read() { return bais.read(); }
                    public boolean isFinished() { return bais.available() == 0; }
                    public boolean isReady() { return true; }
                    public void setReadListener(ReadListener l) {}
                };
            }
            public java.io.BufferedReader getReader() {
                return new java.io.BufferedReader(new java.io.InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
            }
        };
        chain.doFilter(replay, res);
    }
    static String hmac(String secret, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] raw = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : raw) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}

// ---------- DTOs ----------
record AgentReq(String username, String password, String name, BigDecimal discount) {}
record RechargeReq(BigDecimal amount) {}
record PackageReq(String name, String cardType, int durationDays, BigDecimal price) {}
record DrawReq(Long packageId, int quantity) {}
record RebindReq(String machineCode) {}

@RestController @RequestMapping("/api")
class CommercialController {
    private final AgentRepo agents; private final PackageRepo packages; private final OrderRepo orders;
    private final CardRepo cards; private final OpLogRepo opLogs; private final OpLogger logger;
    private final JwtService jwt; private final BCryptPasswordEncoder encoder;
    CommercialController(AgentRepo a, PackageRepo p, OrderRepo o, CardRepo c, OpLogRepo l, OpLogger lg,
                         JwtService j, BCryptPasswordEncoder e) {
        agents = a; packages = p; orders = o; cards = c; opLogs = l; logger = lg; jwt = j; encoder = e;
    }
    private Map<String, Object> ok(Object d) { return Map.of("code", 0, "message", "ok", "data", d); }
    private Map<String, Object> fail(int c, String m) { return Map.of("code", c, "message", m); }
    private String operator(HttpServletRequest req) {
        String auth = req.getHeader("Authorization");
        return auth == null ? "anonymous" : String.valueOf(jwt.subject(auth.substring(7)));
    }

    // ----- agents -----
    @GetMapping("/agents")
    Map<String, Object> agentList() { return ok(agents.findAll().stream().map(this::agentView).toList()); }

    @PostMapping("/agents") @Transactional
    ResponseEntity<?> agentCreate(@RequestBody AgentReq req, HttpServletRequest http) {
        if (agents.findByUsername(req.username()).isPresent())
            return ResponseEntity.ok(fail(409, "代理账号已存在"));
        Agent a = new Agent();
        a.username = req.username(); a.passwordHash = encoder.encode(req.password());
        a.name = req.name(); if (req.discount() != null) a.discount = req.discount();
        agents.save(a); logger.log(operator(http), "AGENT_CREATE", a.username);
        return ResponseEntity.ok(ok(agentView(a)));
    }

    @PostMapping("/agents/{id}/recharge") @Transactional
    Map<String, Object> recharge(@PathVariable Long id, @RequestBody RechargeReq req, HttpServletRequest http) {
        Agent a = agents.findById(id).orElseThrow();
        a.balance = a.balance.add(req.amount()); agents.save(a);
        logger.log(operator(http), "AGENT_RECHARGE", a.username + " +" + req.amount());
        return ok(agentView(a));
    }

    @PostMapping("/agents/{id}/toggle") @Transactional
    Map<String, Object> agentToggle(@PathVariable Long id, HttpServletRequest http) {
        Agent a = agents.findById(id).orElseThrow();
        a.status = "ENABLED".equals(a.status) ? "DISABLED" : "ENABLED"; agents.save(a);
        logger.log(operator(http), "AGENT_TOGGLE", a.username + " -> " + a.status);
        return ok(agentView(a));
    }

    @PostMapping("/auth/agent-login")
    ResponseEntity<?> agentLogin(@RequestBody LoginReq req) {
        var a = agents.findByUsername(req.username());
        if (a.isEmpty() || !encoder.matches(req.password(), a.get().passwordHash))
            return ResponseEntity.status(401).body(fail(401, "代理账号或密码错误"));
        if (!"ENABLED".equals(a.get().status)) return ResponseEntity.ok(fail(403, "代理已禁用"));
        return ResponseEntity.ok(ok(Map.of("token", jwt.issue("agent:" + req.username()),
                "username", req.username(), "balance", a.get().balance)));
    }

    // agent draw cards (deduct balance) — admin can also draw for an agent via /agents/{id}/draw
    @PostMapping("/agents/{id}/draw") @Transactional
    ResponseEntity<?> drawFor(@PathVariable Long id, @RequestBody DrawReq req, HttpServletRequest http) {
        return doDraw(agents.findById(id).orElseThrow(), req, operator(http));
    }

    @PostMapping("/agent/draw") @Transactional
    ResponseEntity<?> drawSelf(@RequestBody DrawReq req, HttpServletRequest http) {
        String op = operator(http);
        if (!op.startsWith("agent:")) return ResponseEntity.ok(fail(403, "仅代理账号可提卡"));
        Agent a = agents.findByUsername(op.substring(6)).orElseThrow();
        return doDraw(a, req, op);
    }

    @GetMapping("/agent/me")
    ResponseEntity<?> me(HttpServletRequest http) {
        String op = operator(http);
        if (!op.startsWith("agent:")) return ResponseEntity.ok(fail(403, "仅代理账号"));
        return ResponseEntity.ok(ok(agentView(agents.findByUsername(op.substring(6)).orElseThrow())));
    }

    private ResponseEntity<?> doDraw(Agent a, DrawReq req, String operator) {
        if (!"ENABLED".equals(a.status)) return ResponseEntity.ok(fail(403, "代理已禁用"));
        CardPackage pkg = packages.findById(req.packageId()).orElseThrow();
        if (!"ENABLED".equals(pkg.status)) return ResponseEntity.ok(fail(403, "套餐已禁用"));
        BigDecimal unit = pkg.price.multiply(a.discount).setScale(2, RoundingMode.HALF_UP);
        BigDecimal total = unit.multiply(BigDecimal.valueOf(req.quantity()));
        if (a.balance.compareTo(total) < 0)
            return ResponseEntity.ok(fail(402, "余额不足，需 " + total + "，当前 " + a.balance));
        a.balance = a.balance.subtract(total); agents.save(a);
        OrderRecord o = new OrderRecord();
        o.orderNo = "ORD" + System.currentTimeMillis() + (int) (Math.random() * 1000);
        o.agentId = a.id; o.packageId = pkg.id; o.quantity = req.quantity();
        o.unitPrice = unit; o.totalAmount = total; orders.save(o);
        List<String> codes = new ArrayList<>();
        String chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        java.security.SecureRandom rnd = new java.security.SecureRandom();
        for (int i = 0; i < req.quantity(); i++) {
            StringBuilder sb = new StringBuilder("NXK-");
            for (int g = 0; g < 4; g++) {
                for (int k = 0; k < 4; k++) sb.append(chars.charAt(rnd.nextInt(chars.length())));
                if (g < 3) sb.append('-');
            }
            CardKey c = new CardKey();
            c.code = sb.toString(); c.cardType = pkg.cardType; c.durationDays = pkg.durationDays;
            c.packageId = pkg.id; c.agentId = a.id; c.price = unit; cards.save(c);
            codes.add(c.code);
        }
        logger.log(operator, "AGENT_DRAW", a.username + " " + pkg.name + " x" + req.quantity() + " -" + total);
        return ResponseEntity.ok(ok(Map.of("orderNo", o.orderNo, "totalAmount", total,
                "balance", a.balance, "codes", codes)));
    }

    // ----- packages -----
    @GetMapping("/packages")
    Map<String, Object> packageList() { return ok(packages.findAll().stream().map(this::pkgView).toList()); }

    @PostMapping("/packages") @Transactional
    Map<String, Object> packageCreate(@RequestBody PackageReq req, HttpServletRequest http) {
        CardPackage p = new CardPackage();
        p.name = req.name(); p.cardType = req.cardType(); p.durationDays = req.durationDays(); p.price = req.price();
        packages.save(p); logger.log(operator(http), "PACKAGE_CREATE", p.name + " " + p.price);
        return ok(pkgView(p));
    }

    @PostMapping("/packages/{id}/toggle") @Transactional
    Map<String, Object> packageToggle(@PathVariable Long id) {
        CardPackage p = packages.findById(id).orElseThrow();
        p.status = "ENABLED".equals(p.status) ? "DISABLED" : "ENABLED"; packages.save(p);
        return ok(pkgView(p));
    }

    @DeleteMapping("/packages/{id}") @Transactional
    Map<String, Object> packageDelete(@PathVariable Long id) { packages.deleteById(id); return ok(Map.of("deleted", id)); }

    // ----- orders / logs / report -----
    @GetMapping("/orders")
    Map<String, Object> orderList() { return ok(orders.findAllByOrderByIdDesc().stream().map(this::orderView).toList()); }

    @GetMapping("/logs")
    Map<String, Object> logList() {
        return ok(opLogs.findTop100ByOrderByIdDesc().stream().map(l -> Map.of(
                "id", l.id, "operator", l.operator, "action", l.action,
                "detail", l.detail == null ? "" : l.detail, "createdAt", l.createdAt.toString())).toList());
    }

    @GetMapping("/report")
    Map<String, Object> report() {
        List<OrderRecord> all = orders.findAll();
        BigDecimal revenue = all.stream().map(o -> o.totalAmount).reduce(BigDecimal.ZERO, BigDecimal::add);
        long sold = all.stream().mapToLong(o -> o.quantity).sum();
        long totalCards = cards.count();
        long activated = cards.countByStatus("ACTIVE") + cards.countByStatus("EXPIRED");
        double rate = totalCards == 0 ? 0 : Math.round(activated * 10000.0 / totalCards) / 100.0;
        Map<String, Object> byPackage = new LinkedHashMap<>();
        for (CardPackage p : packages.findAll()) {
            long qty = all.stream().filter(o -> p.id.equals(o.packageId)).mapToLong(o -> o.quantity).sum();
            BigDecimal amt = all.stream().filter(o -> p.id.equals(o.packageId))
                    .map(o -> o.totalAmount).reduce(BigDecimal.ZERO, BigDecimal::add);
            byPackage.put(p.name, Map.of("quantity", qty, "amount", amt));
        }
        List<Map<String, Object>> last7 = new ArrayList<>();
        for (int i = 6; i >= 0; i--) {
            LocalDate day = LocalDate.now().minusDays(i);
            long qty = all.stream().filter(o -> LocalDateTime.ofInstant(o.createdAt, ZoneId.systemDefault()).toLocalDate().equals(day))
                    .mapToLong(o -> o.quantity).sum();
            BigDecimal amt = all.stream().filter(o -> LocalDateTime.ofInstant(o.createdAt, ZoneId.systemDefault()).toLocalDate().equals(day))
                    .map(o -> o.totalAmount).reduce(BigDecimal.ZERO, BigDecimal::add);
            last7.add(Map.of("date", day.toString(), "quantity", qty, "amount", amt));
        }
        return ok(Map.of("revenue", revenue, "soldCards", sold, "orderCount", all.size(),
                "totalCards", totalCards, "activatedCards", activated, "activationRate", rate,
                "byPackage", byPackage, "last7Days", last7));
    }

    // ----- export / rebind -----
    @GetMapping("/cards/export")
    ResponseEntity<String> export(@RequestParam(required = false) String status, HttpServletRequest http) {
        List<CardKey> all = (status == null || status.isBlank())
                ? cards.findAllByOrderByIdDesc() : cards.findByStatusOrderByIdDesc(status);
        StringBuilder sb = new StringBuilder("code,cardType,durationDays,status,machineCode,expiresAt,price\n");
        for (CardKey c : all) {
            sb.append(c.code).append(',').append(c.cardType).append(',').append(c.durationDays).append(',')
              .append(c.status).append(',').append(c.machineCode == null ? "" : c.machineCode).append(',')
              .append(c.expiresAt == null ? "" : c.expiresAt.toString()).append(',')
              .append(c.price == null ? "" : c.price).append('\n');
        }
        logger.log(operator(http), "CARD_EXPORT", all.size() + " cards");
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=nexkey-cards.csv")
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .body(sb.toString());
    }

    @PostMapping("/cards/{id}/rebind") @Transactional
    Map<String, Object> rebind(@PathVariable Long id, @RequestBody RebindReq req, HttpServletRequest http) {
        CardKey c = cards.findById(id).orElseThrow();
        String old = c.machineCode;
        c.machineCode = req.machineCode(); c.updatedAt = Instant.now(); cards.save(c);
        logger.log(operator(http), "CARD_REBIND", c.code + " " + old + " -> " + req.machineCode());
        return ok(Map.of("id", c.id, "code", c.code, "machineCode", c.machineCode, "status", c.status));
    }

    private Map<String, Object> agentView(Agent a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.id); m.put("username", a.username); m.put("name", a.name == null ? "" : a.name);
        m.put("balance", a.balance); m.put("discount", a.discount); m.put("status", a.status);
        m.put("createdAt", a.createdAt.toString()); return m;
    }
    private Map<String, Object> pkgView(CardPackage p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.id); m.put("name", p.name); m.put("cardType", p.cardType);
        m.put("durationDays", p.durationDays); m.put("price", p.price); m.put("status", p.status); return m;
    }
    private Map<String, Object> orderView(OrderRecord o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", o.id); m.put("orderNo", o.orderNo); m.put("agentId", o.agentId == null ? "" : o.agentId);
        m.put("packageId", o.packageId == null ? "" : o.packageId); m.put("quantity", o.quantity);
        m.put("unitPrice", o.unitPrice); m.put("totalAmount", o.totalAmount); m.put("status", o.status);
        m.put("createdAt", o.createdAt.toString()); return m;
    }
}
