package com.nexkey;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import jakarta.persistence.*;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import jakarta.validation.constraints.*;
import org.springframework.beans.factory.annotation.*;
import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.*;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.http.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.stereotype.*;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.*;
import java.util.*;

@SpringBootApplication
public class NexkeyApplication {
    public static void main(String[] args) { SpringApplication.run(NexkeyApplication.class, args); }
}

// ---------- Entities ----------
@Entity @Table(name = "admin_user")
class AdminUser {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(unique = true, nullable = false) public String username;
    @Column(name = "password_hash", nullable = false) public String passwordHash;
    @Column(name = "created_at") public Instant createdAt = Instant.now();
}

@Entity @Table(name = "card_key")
class CardKey {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(unique = true, nullable = false) public String code;
    @Column(name = "card_type", nullable = false) public String cardType;
    @Column(name = "duration_days", nullable = false) public int durationDays;
    @Column(nullable = false) public String status = "UNUSED"; // UNUSED ACTIVE DISABLED EXPIRED
    @Column(name = "machine_code") public String machineCode;
    @Column(name = "activated_at") public Instant activatedAt;
    @Column(name = "expires_at") public Instant expiresAt;
    public String remark;
    @Column(name="package_id") public Long packageId;
    @Column(name="agent_id") public Long agentId;
    public java.math.BigDecimal price;
    @Column(name = "created_at") public Instant createdAt = Instant.now();
    @Column(name = "updated_at") public Instant updatedAt = Instant.now();
}

@Entity @Table(name = "activation_log")
class ActivationLog {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "card_code", nullable = false) public String cardCode;
    @Column(name = "machine_code") public String machineCode;
    @Column(nullable = false) public String action;
    public String result;
    @Column(name = "created_at") public Instant createdAt = Instant.now();
}

interface AdminRepo extends JpaRepository<AdminUser, Long> { Optional<AdminUser> findByUsername(String u); }
interface CardRepo extends JpaRepository<CardKey, Long> {
    Optional<CardKey> findByCode(String code);
    List<CardKey> findByStatusOrderByIdDesc(String status);
    List<CardKey> findAllByOrderByIdDesc();
    long countByStatus(String status);
}
interface LogRepo extends JpaRepository<ActivationLog, Long> {}

// ---------- JWT ----------
@Component
class JwtService {
    private final SecretKey key; private final long expireHours;
    JwtService(@Value("${nexkey.jwt-secret}") String secret, @Value("${nexkey.jwt-expire-hours:24}") long h) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8)); this.expireHours = h;
    }
    String issue(String username) {
        Instant now = Instant.now();
        return Jwts.builder().subject(username).issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(Duration.ofHours(expireHours)))).signWith(key).compact();
    }
    String subject(String token) {
        try { return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload().getSubject(); }
        catch (Exception e) { return null; }
    }
    boolean valid(String token) {
        try { Jwts.parser().verifyWith(key).build().parseSignedClaims(token); return true; }
        catch (Exception e) { return false; }
    }
}

@Component
class JwtFilter extends OncePerRequestFilter {
    private final JwtService jwt;
    JwtFilter(JwtService jwt) { this.jwt = jwt; }
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String path = req.getRequestURI();
        boolean open = path.equals("/") || path.startsWith("/index") || path.startsWith("/api/auth/")
                || path.startsWith("/api/public/") || path.endsWith(".css") || path.endsWith(".js") || path.endsWith(".ico");
        if (!open) {
            String auth = req.getHeader("Authorization");
            if (auth == null || !auth.startsWith("Bearer ") || !jwt.valid(auth.substring(7))) {
                res.setStatus(401); res.setContentType("application/json;charset=UTF-8");
                res.getWriter().write("{\"code\":401,\"message\":\"unauthorized\"}"); return;
            }
        }
        chain.doFilter(req, res);
    }
}

@Configuration
class SecurityConfig {
    @Bean SecurityFilterChain chain(HttpSecurity http, JwtFilter jwtFilter) throws Exception {
        return http.csrf(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class).build();
    }
    @Bean BCryptPasswordEncoder encoder() { return new BCryptPasswordEncoder(); }
}

// ---------- Init admin ----------
@Component
class AdminInitializer implements ApplicationRunner {
    private final AdminRepo repo; private final BCryptPasswordEncoder encoder;
    @Value("${nexkey.admin-username}") String username;
    @Value("${nexkey.admin-password}") String password;
    AdminInitializer(AdminRepo repo, BCryptPasswordEncoder encoder) { this.repo = repo; this.encoder = encoder; }
    public void run(ApplicationArguments args) {
        if (repo.findByUsername(username).isEmpty()) {
            AdminUser u = new AdminUser(); u.username = username; u.passwordHash = encoder.encode(password);
            repo.save(u);
        }
    }
}

// ---------- DTOs ----------
record LoginReq(@NotBlank String username, @NotBlank String password) {}
record GenerateReq(@NotBlank String cardType, @Min(1) int durationDays, @Min(1) @Max(10000) int quantity, String remark) {}
record ActivateReq(@NotBlank String code, @NotBlank String machineCode) {}
record VerifyReq(@NotBlank String code, String machineCode) {}

// ---------- Controllers ----------
@RestController @RequestMapping("/api")
class ApiController {
    private final AdminRepo admins; private final CardRepo cards; private final LogRepo logs;
    private final JwtService jwt; private final BCryptPasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();
    ApiController(AdminRepo a, CardRepo c, LogRepo l, JwtService j, BCryptPasswordEncoder e) {
        admins = a; cards = c; logs = l; jwt = j; encoder = e;
    }
    private Map<String, Object> ok(Object data) { return Map.of("code", 0, "message", "ok", "data", data); }
    private Map<String, Object> fail(int code, String msg) { return Map.of("code", code, "message", msg); }

    @PostMapping("/auth/login")
    ResponseEntity<?> login(@RequestBody LoginReq req) {
        var user = admins.findByUsername(req.username());
        if (user.isEmpty() || !encoder.matches(req.password(), user.get().passwordHash))
            return ResponseEntity.status(401).body(fail(401, "用户名或密码错误"));
        return ResponseEntity.ok(ok(Map.of("token", jwt.issue(req.username()), "username", req.username())));
    }

    @GetMapping("/stats")
    Map<String, Object> stats() {
        refreshExpired();
        return ok(Map.of("total", cards.count(), "unused", cards.countByStatus("UNUSED"),
                "active", cards.countByStatus("ACTIVE"), "disabled", cards.countByStatus("DISABLED"),
                "expired", cards.countByStatus("EXPIRED")));
    }

    @PostMapping("/cards/generate") @Transactional
    Map<String, Object> generate(@RequestBody GenerateReq req) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < req.quantity(); i++) {
            CardKey c = new CardKey();
            c.code = newCode(); c.cardType = req.cardType(); c.durationDays = req.durationDays();
            c.remark = req.remark(); cards.save(c); out.add(view(c));
        }
        return ok(out);
    }

    @GetMapping("/cards")
    Map<String, Object> list(@RequestParam(required = false) String status,
                             @RequestParam(required = false) String keyword) {
        refreshExpired();
        List<CardKey> all = (status == null || status.isBlank())
                ? cards.findAllByOrderByIdDesc() : cards.findByStatusOrderByIdDesc(status);
        if (keyword != null && !keyword.isBlank())
            all = all.stream().filter(c -> c.code.contains(keyword.toUpperCase())).toList();
        return ok(all.stream().map(this::view).toList());
    }

    @PostMapping("/cards/{id}/disable") @Transactional
    Map<String, Object> disable(@PathVariable Long id) {
        var c = cards.findById(id).orElseThrow();
        c.status = "DISABLED"; c.updatedAt = Instant.now(); cards.save(c); return ok(view(c));
    }

    @PostMapping("/cards/{id}/enable") @Transactional
    Map<String, Object> enable(@PathVariable Long id) {
        var c = cards.findById(id).orElseThrow();
        c.status = c.activatedAt == null ? "UNUSED" : "ACTIVE"; c.updatedAt = Instant.now();
        cards.save(c); return ok(view(c));
    }

    @DeleteMapping("/cards/{id}") @Transactional
    Map<String, Object> delete(@PathVariable Long id) { cards.deleteById(id); return ok(Map.of("deleted", id)); }

    @PostMapping("/cards/{id}/unbind") @Transactional
    Map<String, Object> unbind(@PathVariable Long id) {
        var c = cards.findById(id).orElseThrow();
        c.machineCode = null; c.updatedAt = Instant.now(); cards.save(c); return ok(view(c));
    }

    // ----- public client APIs -----
    @PostMapping("/public/activate") @Transactional
    ResponseEntity<?> activate(@RequestBody ActivateReq req) {
        var opt = cards.findByCode(req.code().trim().toUpperCase());
        if (opt.isEmpty()) return ResponseEntity.ok(fail(404, "卡密不存在"));
        CardKey c = opt.get(); refreshOne(c);
        if ("DISABLED".equals(c.status)) return log(req, "ACTIVATE", fail(403, "卡密已被禁用"));
        if ("EXPIRED".equals(c.status)) return log(req, "ACTIVATE", fail(403, "卡密已过期"));
        if (c.machineCode != null && !c.machineCode.equals(req.machineCode()))
            return log(req, "ACTIVATE", fail(409, "卡密已绑定其他机器"));
        if (c.activatedAt == null) {
            c.activatedAt = Instant.now();
            c.expiresAt = c.activatedAt.plus(Duration.ofDays(c.durationDays));
        }
        c.machineCode = req.machineCode(); c.status = "ACTIVE"; c.updatedAt = Instant.now();
        cards.save(c);
        return log(req, "ACTIVATE", ok(view(c)));
    }

    @PostMapping("/public/verify")
    ResponseEntity<?> verify(@RequestBody VerifyReq req) {
        var opt = cards.findByCode(req.code().trim().toUpperCase());
        if (opt.isEmpty()) return ResponseEntity.ok(fail(404, "卡密不存在"));
        CardKey c = opt.get(); refreshOne(c);
        if ("DISABLED".equals(c.status)) return ResponseEntity.ok(fail(403, "卡密已被禁用"));
        if ("EXPIRED".equals(c.status)) return ResponseEntity.ok(fail(403, "卡密已过期"));
        if (!"ACTIVE".equals(c.status)) return ResponseEntity.ok(fail(403, "卡密未激活"));
        if (req.machineCode() != null && c.machineCode != null && !c.machineCode.equals(req.machineCode()))
            return ResponseEntity.ok(fail(409, "机器码不匹配"));
        long remain = Duration.between(Instant.now(), c.expiresAt).toDays();
        Map<String, Object> data = new LinkedHashMap<>(view(c)); data.put("remainingDays", remain);
        return ResponseEntity.ok(ok(data));
    }

    private ResponseEntity<?> log(ActivateReq req, String action, Map<String, Object> body) {
        ActivationLog l = new ActivationLog();
        l.cardCode = req.code(); l.machineCode = req.machineCode(); l.action = action;
        l.result = String.valueOf(body.get("message")); logs.save(l);
        return ResponseEntity.ok(body);
    }

    private void refreshExpired() { cards.findAll().forEach(this::refreshOne); }
    private void refreshOne(CardKey c) {
        if ("ACTIVE".equals(c.status) && c.expiresAt != null && Instant.now().isAfter(c.expiresAt)) {
            c.status = "EXPIRED"; c.updatedAt = Instant.now(); cards.save(c);
        }
    }
    String newCode() {
        String chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        StringBuilder sb = new StringBuilder("NXK-");
        for (int g = 0; g < 4; g++) {
            for (int i = 0; i < 4; i++) sb.append(chars.charAt(random.nextInt(chars.length())));
            if (g < 3) sb.append('-');
        }
        return sb.toString();
    }
    private Map<String, Object> view(CardKey c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.id); m.put("code", c.code); m.put("cardType", c.cardType);
        m.put("durationDays", c.durationDays); m.put("status", c.status);
        m.put("machineCode", c.machineCode == null ? "" : c.machineCode);
        m.put("activatedAt", c.activatedAt == null ? "" : c.activatedAt.toString());
        m.put("expiresAt", c.expiresAt == null ? "" : c.expiresAt.toString());
        m.put("remark", c.remark == null ? "" : c.remark);
        m.put("createdAt", c.createdAt.toString());
        return m;
    }
}
