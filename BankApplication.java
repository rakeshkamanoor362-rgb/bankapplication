package com.example.bank;
//JAVA 17
//COMPILE_OPTIONS -encoding UTF-8 --release 17
//DEPS org.springframework.boot:spring-boot-starter-web:3.3.5
//DEPS org.springframework.boot:spring-boot-starter-validation:3.3.5

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.stereotype.Service;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/*
 * NovaBank: one file with the Spring Boot backend and the HTML/CSS/JS frontend.
 * Run with:  jbang BankApplication.java
 * Then open: http://localhost:8080
 *
 * Click "Create an account" to open one.
 */
@SpringBootApplication
public class BankApplication {

    public static void main(String[] args) {
        SpringApplication.run(BankApplication.class, args);
    }
}

// ============================================================
// Request and response types
// ============================================================

record LoginRequest(
        @NotBlank(message = "Enter your username.") String username,
        @NotBlank(message = "Enter your password.") String password) {}

record RegisterRequest(
        @NotBlank(message = "Enter your full name.")
        @Size(max = 60, message = "Keep your name under 60 characters.") String name,
        @NotBlank(message = "Choose a username.")
        @Pattern(regexp = "[A-Za-z0-9_]{3,20}", message = "Use 3 to 20 letters, numbers, or underscores.") String username,
        @NotBlank(message = "Choose a password.")
        @Size(min = 8, max = 72, message = "Use at least 8 characters.") String password) {}

record TransferRequest(
        @NotBlank(message = "Enter the recipient's account number.") String toAccount,
        @NotBlank(message = "Enter an amount.") String amount,
        @Size(max = 80, message = "Keep notes under 80 characters.") String note) {}

record User(String username, String name, String accountNumber, String passwordHash) {}

record Session(String username, Instant expires) {}

record Profile(String username, String name, String accountNumber, long balanceCents) {}

record Payee(String name, String accountNumber) {}

record Transfer(String id, String fromAccount, String fromName, String toAccount, String toName,
                long cents, String note, Instant at) {}

record Notice(String id, String title, String body, Instant at, boolean read) {}

record Page<T>(List<T> items, boolean hasMore) {}

class BankException extends RuntimeException {
    final HttpStatus status;

    BankException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }
}

// ============================================================
// Helpers: money and passwords
// ============================================================

final class Money {
    private Money() {}

    /** Converts "25", "25.5" or "25.50" to cents. Rejects zero, negatives, and too many decimals. */
    static long parseCents(String text) {
        try {
            BigDecimal value = new BigDecimal(text.trim());
            if (value.signum() <= 0) {
                throw new IllegalArgumentException("Amount must be greater than zero.");
            }
            if (value.stripTrailingZeros().scale() > 2) {
                throw new IllegalArgumentException("Use at most two decimal places.");
            }
            BigDecimal cents = value.movePointRight(2);
            if (cents.compareTo(BigDecimal.valueOf(BankService.MAX_TRANSFER_CENTS)) > 0) {
                throw new IllegalArgumentException("Transfers are limited to $10,000.00 at a time.");
            }
            return cents.setScale(0, RoundingMode.UNNECESSARY).longValueExact();
        } catch (NumberFormatException | ArithmeticException e) {
            throw new IllegalArgumentException("Enter a valid amount, like 25 or 25.50.");
        }
    }

    static String format(long cents) {
        return String.format(Locale.US, "$%,.2f", cents / 100.0);
    }
}

final class Passwords {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int ITERATIONS = 120_000;

    private Passwords() {}

    static String create(String password) {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return encode(password, salt);
    }

    static boolean verify(String password, String stored) {
        String[] parts = stored.split(":");
        byte[] salt = Base64.getDecoder().decode(parts[0]);
        byte[] candidate = encode(password, salt).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(candidate, stored.getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256);
            byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(salt) + ":" + Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new IllegalStateException("Password hashing failed", e);
        }
    }
}

// ============================================================
// Business logic
// ============================================================

@Service
class BankService {

    static final long MAX_TRANSFER_CENTS = 1_000_000L;   // $10,000.00
    static final long STARTING_BALANCE_CENTS = 50_000L;  // $500.00 for every new account
    private static final Duration SESSION_TTL = Duration.ofHours(12);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Map<String, User> users = new LinkedHashMap<>();
    private final Map<String, User> byAccount = new HashMap<>();
    private final Map<String, Long> balances = new HashMap<>();
    private final Map<String, Session> sessions = new HashMap<>();
    private final List<Transfer> transfers = new ArrayList<>();          // oldest first
    private final Map<String, Transfer> idempotent = new HashMap<>();
    private final Map<String, List<Notice>> notices = new HashMap<>();   // newest first

    BankService() {
        // No demo accounts. Every account is created through register().
    }

    private User addUser(String username, String name, String account, long cents, String password) {
        User user = new User(username, name, account, Passwords.create(password));
        users.put(username, user);
        byAccount.put(account, user);
        balances.put(account, cents);
        notices.put(username, new ArrayList<>());
        notify(username, "Welcome to NovaBank", "Your account " + account + " is ready. Send money any time.");
        return user;
    }

    // ----- Accounts -----

    synchronized User register(String username, String name, String password) {
        if (users.containsKey(username)) {
            throw new BankException(HttpStatus.CONFLICT, "That username is taken. Try another.");
        }
        return addUser(username, name, newAccountNumber(), STARTING_BALANCE_CENTS, password);
    }

    private String newAccountNumber() {
        String number;
        do {
            number = "NB-" + (1000 + RANDOM.nextInt(9000));
        } while (byAccount.containsKey(number));
        return number;
    }

    // ----- Sessions -----

    synchronized String login(String username, String password) {
        User user = users.get(username);
        if (user == null) {
            throw new BankException(HttpStatus.NOT_FOUND, "No account found for that username. You can create one below.");
        }
        if (!Passwords.verify(password, user.passwordHash())) {
            throw new BankException(HttpStatus.UNAUTHORIZED, "Incorrect password. Please try again.");
        }
        return issueToken(user);
    }

    synchronized String issueToken(User user) {
        String token = newToken();
        sessions.put(token, new Session(user.username(), Instant.now().plus(SESSION_TTL)));
        return token;
    }

    synchronized User userForToken(String token) {
        Session session = token == null ? null : sessions.get(token);
        if (session == null) {
            throw new BankException(HttpStatus.UNAUTHORIZED, "Please sign in to continue.");
        }
        if (session.expires().isBefore(Instant.now())) {
            sessions.remove(token);
            throw new BankException(HttpStatus.UNAUTHORIZED, "Your session has expired. Please sign in again.");
        }
        return users.get(session.username());
    }

    synchronized void logout(String token) {
        if (token != null) sessions.remove(token);
    }

    private static String newToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    // ----- Reads -----

    synchronized Profile profile(User me) {
        return new Profile(me.username(), me.name(), me.accountNumber(), balances.get(me.accountNumber()));
    }

    synchronized Payee payee(String accountNumber) {
        User user = byAccount.get(normalize(accountNumber));
        if (user == null) {
            throw new BankException(HttpStatus.NOT_FOUND, "No NovaBank account matches that number.");
        }
        return new Payee(user.name(), user.accountNumber());
    }

    /** Returns one page of this user's transfers, newest first. */
    synchronized Page<Transfer> history(User me, String filter, String query, int page, int size) {
        String needle = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        List<Transfer> matches = new ArrayList<>();

        for (int i = transfers.size() - 1; i >= 0; i--) {
            Transfer t = transfers.get(i);
            boolean sent = t.fromAccount().equals(me.accountNumber());
            boolean received = t.toAccount().equals(me.accountNumber());
            if (!sent && !received) continue;
            if ("sent".equals(filter) && !sent) continue;
            if ("received".equals(filter) && !received) continue;

            String haystack = (t.fromName() + " " + t.toName() + " " + t.note()).toLowerCase(Locale.ROOT);
            if (!needle.isEmpty() && !haystack.contains(needle)) continue;
            matches.add(t);
        }

        int from = Math.min(page * size, matches.size());
        int to = Math.min(from + size, matches.size());
        return new Page<>(matches.subList(from, to), to < matches.size());
    }

    synchronized List<Notice> notices(User me) {
        return new ArrayList<>(notices.get(me.username()));
    }

    // ----- Writes -----

    synchronized Transfer transfer(User me, String idempotencyKey, String toAccount, long cents, String note) {
        String scopedKey = idempotencyKey == null ? null : me.username() + ":" + idempotencyKey;
        if (scopedKey != null && idempotent.containsKey(scopedKey)) {
            return idempotent.get(scopedKey);   // retry of a transfer that already succeeded
        }

        User recipient = byAccount.get(normalize(toAccount));
        if (recipient == null) {
            throw new BankException(HttpStatus.NOT_FOUND, "No NovaBank account matches that number.");
        }
        if (recipient.username().equals(me.username())) {
            throw new BankException(HttpStatus.BAD_REQUEST, "You can't send money to your own account.");
        }

        long available = balances.get(me.accountNumber());
        if (available < cents) {
            throw new BankException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Insufficient funds. Your available balance is " + Money.format(available) + ".");
        }

        balances.merge(me.accountNumber(), -cents, Long::sum);
        balances.merge(recipient.accountNumber(), cents, Long::sum);

        String cleanNote = note == null ? "" : note.strip();
        Transfer transfer = new Transfer(UUID.randomUUID().toString(),
                me.accountNumber(), me.name(), recipient.accountNumber(), recipient.name(),
                cents, cleanNote, Instant.now());
        transfers.add(transfer);
        if (scopedKey != null) idempotent.put(scopedKey, transfer);

        notify(me.username(), "Payment sent", Money.format(cents) + " to " + recipient.name() + " was sent.");
        notify(recipient.username(), "Payment received", Money.format(cents) + " from " + me.name() + " arrived.");
        return transfer;
    }

    synchronized void markAllRead(User me) {
        notices.get(me.username()).replaceAll(n ->
                new Notice(n.id(), n.title(), n.body(), n.at(), true));
    }

    private void notify(String username, String title, String body) {
        List<Notice> list = notices.get(username);
        list.add(0, new Notice(UUID.randomUUID().toString(), title, body, Instant.now(), false));
        if (list.size() > 50) list.remove(list.size() - 1);
    }

    private static String normalize(String accountNumber) {
        return accountNumber == null ? "" : accountNumber.trim().toUpperCase(Locale.ROOT);
    }
}

// ============================================================
// REST API
// ============================================================

@RestController
@RequestMapping("/api")
class BankController {

    private final BankService bank;

    BankController(BankService bank) {
        this.bank = bank;
    }

    @PostMapping("/auth/login")
    Map<String, Object> login(@Valid @RequestBody LoginRequest request) {
        String username = request.username().trim().toLowerCase(Locale.ROOT);
        String token = bank.login(username, request.password());
        Profile profile = bank.profile(bank.userForToken(token));
        return Map.of("token", token, "profile", profile);
    }

    @PostMapping("/auth/register")
    ResponseEntity<Map<String, Object>> register(@Valid @RequestBody RegisterRequest request) {
        String username = request.username().trim().toLowerCase(Locale.ROOT);
        User user = bank.register(username, request.name().trim(), request.password());
        String token = bank.issueToken(user);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(Map.of("token", token, "profile", bank.profile(user)));
    }

    @PostMapping("/auth/logout")
    Map<String, String> logout(@RequestHeader(value = "Authorization", required = false) String auth) {
        bank.logout(tokenOf(auth));
        return Map.of("status", "ok");
    }

    @GetMapping("/me")
    Profile me(@RequestHeader(value = "Authorization", required = false) String auth) {
        return bank.profile(currentUser(auth));
    }

    @GetMapping("/accounts/lookup")
    Payee lookup(@RequestHeader(value = "Authorization", required = false) String auth,
                 @RequestParam String number) {
        currentUser(auth);
        return bank.payee(number);
    }

    @GetMapping("/transfers")
    Page<Transfer> transfers(@RequestHeader(value = "Authorization", required = false) String auth,
                             @RequestParam(defaultValue = "all") String filter,
                             @RequestParam(defaultValue = "") String q,
                             @RequestParam(defaultValue = "0") int page,
                             @RequestParam(defaultValue = "10") int size) {
        User me = currentUser(auth);
        int safeSize = Math.min(Math.max(size, 1), 50);
        return bank.history(me, filter, q, Math.max(page, 0), safeSize);
    }

    @PostMapping("/transfers")
    ResponseEntity<Transfer> transfer(@RequestHeader(value = "Authorization", required = false) String auth,
                                      @RequestHeader(value = "Idempotency-Key", required = false) String key,
                                      @Valid @RequestBody TransferRequest request) {
        User me = currentUser(auth);
        long cents = Money.parseCents(request.amount());
        Transfer created = bank.transfer(me, key, request.toAccount(), cents, request.note());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/notifications")
    List<Notice> notifications(@RequestHeader(value = "Authorization", required = false) String auth) {
        return bank.notices(currentUser(auth));
    }

    @PostMapping("/notifications/read-all")
    Map<String, String> readAll(@RequestHeader(value = "Authorization", required = false) String auth) {
        bank.markAllRead(currentUser(auth));
        return Map.of("status", "ok");
    }

    private User currentUser(String authHeader) {
        return bank.userForToken(tokenOf(authHeader));
    }

    private static String tokenOf(String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) return null;
        return authHeader.substring(7).trim();
    }
}

@RestControllerAdvice
class ApiErrors {

    @ExceptionHandler(BankException.class)
    ResponseEntity<Map<String, Object>> handleBank(BankException ex) {
        return ResponseEntity.status(ex.status).body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<Map<String, Object>> handleBadInput(IllegalArgumentException ex) {
        return ResponseEntity.badRequest()
                .body(Map.of("error", ex.getMessage(), "fields", Map.of("amount", ex.getMessage())));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        Map<String, String> fields = new LinkedHashMap<>();
        for (FieldError error : ex.getBindingResult().getFieldErrors()) {
            fields.putIfAbsent(error.getField(), String.valueOf(error.getDefaultMessage()));
        }
        String first = fields.values().stream().findFirst().orElse("Please check the form.");
        return ResponseEntity.badRequest().body(Map.of("error", first, "fields", fields));
    }
}

// ============================================================
// Frontend (served at "/")
// ============================================================

@Controller
class PageController {

    @GetMapping(value = "/", produces = MediaType.TEXT_HTML_VALUE)
    @ResponseBody
    String index() {
        return PAGE;
    }

    static final String PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'">
<title>NovaBank · Banking, simplified</title>
<script>
  (function () {
    try {
      var t = localStorage.getItem("nb.theme");
      if (t) document.documentElement.dataset.theme = t;
    } catch (e) { /* storage unavailable */ }
  })();
</script>
<style>
  :root {
    --bg: #f5f7fb; --surface: #ffffff; --surface-2: #f1f4f9;
    --text: #0f172a; --muted: #5b6678; --line: #e3e8f0;
    --brand: #2563eb; --brand-2: #7c3aed; --brand-ink: #ffffff;
    --ok: #047857; --ok-bg: #d1fae5; --bad: #b42318; --bad-bg: #fee4e2;
    --radius: 18px;
    --shadow: 0 1px 2px rgba(15,23,42,.05), 0 12px 32px rgba(15,23,42,.06);
    color-scheme: light;
  }
  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) {
      --bg: #0b1120; --surface: #111a2e; --surface-2: #18243d;
      --text: #e8edf7; --muted: #9aa6bb; --line: #243250;
      --brand: #60a5fa; --brand-2: #a78bfa; --brand-ink: #0b1120;
      --ok: #34d399; --ok-bg: #053b2b; --bad: #f87171; --bad-bg: #4a1717;
      --shadow: none; color-scheme: dark;
    }
  }
  :root[data-theme="dark"] {
    --bg: #0b1120; --surface: #111a2e; --surface-2: #18243d;
    --text: #e8edf7; --muted: #9aa6bb; --line: #243250;
    --brand: #60a5fa; --brand-2: #a78bfa; --brand-ink: #0b1120;
    --ok: #34d399; --ok-bg: #053b2b; --bad: #f87171; --bad-bg: #4a1717;
    --shadow: none; color-scheme: dark;
  }

  *, *::before, *::after { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body {
    margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5; -webkit-font-smoothing: antialiased;
  }
  h1, h2 { margin: 0; letter-spacing: -.01em; }
  h2 { font-size: 1.05rem; }
  p { margin: 0; }
  button, input, select { font: inherit; color: inherit; }
  button { cursor: pointer; }
  button:disabled { cursor: not-allowed; opacity: .6; }
  :focus-visible { outline: 3px solid var(--brand); outline-offset: 2px; border-radius: 6px; }
  .muted { color: var(--muted); }
  .row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .skip { position: absolute; left: -999px; top: 8px; background: var(--brand); color: var(--brand-ink);
    padding: 8px 12px; border-radius: 8px; z-index: 100; }
  .skip:focus { left: 12px; }
  .offline { position: fixed; top: 0; left: 0; right: 0; background: var(--bad); color: #fff;
    text-align: center; padding: 8px; font-size: .9rem; z-index: 80; }

  /* ---------- Buttons and inputs ---------- */
  .btn { height: 46px; padding: 0 20px; border-radius: 12px; border: 1px solid transparent;
    font-weight: 650; display: inline-flex; align-items: center; justify-content: center; gap: 10px;
    transition: transform .08s ease, background .15s ease, filter .15s ease; }
  .btn:active { transform: scale(.98); }
  .btn.primary { background: linear-gradient(135deg, var(--brand), var(--brand-2)); color: var(--brand-ink); }
  .btn.primary:hover { filter: brightness(1.07); }
  .btn.ghost { background: transparent; border-color: var(--line); color: var(--text); }
  .btn.ghost:hover { background: var(--surface-2); }
  .btn.block { width: 100%; }
  .link-btn { background: none; border: 0; color: var(--brand); font-weight: 600; padding: 6px 10px; border-radius: 8px; }
  .link-btn:hover { background: var(--surface-2); }
  .icon-btn { width: 42px; height: 42px; border-radius: 12px; border: 1px solid var(--line);
    background: var(--surface); position: relative; display: grid; place-items: center; font-size: 1rem; }
  .icon-btn:hover { background: var(--surface-2); }
  .chip { height: 34px; padding: 0 14px; border-radius: 999px; border: 1px solid var(--line);
    background: var(--surface); font-weight: 600; font-size: .9rem; }
  .chip:hover { border-color: var(--brand); color: var(--brand); }
  .chips { display: flex; gap: 8px; flex-wrap: wrap; }
  .spinner { width: 16px; height: 16px; border-radius: 50%; border: 2px solid currentColor;
    border-right-color: transparent; animation: spin .7s linear infinite; display: none; }
  button.loading .spinner { display: inline-block; }

  form { display: grid; gap: 16px; }
  .field { display: grid; gap: 6px; }
  label { font-size: .9rem; font-weight: 600; }
  input { width: 100%; height: 46px; padding: 0 14px; border: 1px solid var(--line); border-radius: 12px;
    background: var(--surface-2); color: var(--text); font-size: 1rem;
    transition: border-color .15s ease, box-shadow .15s ease; }
  input:focus { outline: none; border-color: var(--brand); box-shadow: 0 0 0 4px rgba(37,99,235,.22); }
  input[aria-invalid="true"] { border-color: var(--bad); }
  .input-wrap { position: relative; display: flex; align-items: center; }
  .input-wrap input { padding-right: 72px; }
  .input-wrap .link-btn { position: absolute; right: 6px; }
  .prefix span { position: absolute; left: 14px; color: var(--muted); font-weight: 600; pointer-events: none; }
  .prefix input { padding-left: 30px; }
  .hint { font-size: .85rem; color: var(--muted); min-height: 1.2em; }
  .hint.ok { color: var(--ok); }
  .hint.bad { color: var(--bad); }
  .field-error { font-size: .85rem; color: var(--bad); }
  .field-error:empty { display: none; }
  .form-error { color: var(--bad); font-size: .9rem; min-height: 1.2em; }

  /* ---------- Sign in and sign up ---------- */
  .auth { min-height: 100vh; display: grid; place-items: center; padding: 24px;
    background: radial-gradient(1200px 600px at 10% -10%, rgba(37,99,235,.18), transparent),
                radial-gradient(900px 500px at 110% 110%, rgba(124,58,237,.16), transparent), var(--bg); }
  .auth-card { width: min(420px, 100%); background: var(--surface); border: 1px solid var(--line);
    border-radius: 22px; padding: 32px; box-shadow: var(--shadow); display: grid; gap: 16px; }
  .auth-card h1 { font-size: 1.6rem; }
  .logo { font-weight: 800; font-size: 1.1rem; color: var(--brand); letter-spacing: -.01em; }
  .fine { font-size: .85rem; color: var(--muted); text-align: center; }
  .auth-card .link-btn { justify-self: center; }
  .auth-foot { display: grid; gap: 10px; justify-items: center; }

  /* ---------- App shell ---------- */
  .topbar { position: sticky; top: 0; z-index: 20; display: flex; align-items: center; justify-content: space-between;
    padding: 12px 24px; background: var(--surface); border-bottom: 1px solid var(--line); }
  .brand { font-weight: 800; font-size: 1.1rem; color: var(--brand); letter-spacing: -.01em; }
  .top-actions { display: flex; align-items: center; gap: 10px; }
  .user { display: flex; align-items: center; gap: 10px; margin-left: 6px; }
  .avatar { width: 38px; height: 38px; border-radius: 12px; display: grid; place-items: center; flex: none;
    background: linear-gradient(135deg, var(--brand), var(--brand-2)); color: #fff; font-weight: 700; }
  .badge { position: absolute; top: -6px; right: -6px; min-width: 20px; height: 20px; padding: 0 6px;
    border-radius: 10px; background: var(--bad); color: #fff; font-size: .72rem; font-weight: 700;
    display: grid; place-items: center; }

  .wrap { max-width: 1080px; margin: 0 auto; padding: 28px 20px 80px; display: grid; gap: 20px; }
  .eyebrow { color: var(--muted); font-size: .9rem; }
  .hero h1 { font-size: clamp(1.5rem, 2.5vw, 2rem); margin-top: 4px; }
  .grid { display: grid; grid-template-columns: 1fr 1.1fr; gap: 20px; align-items: start; }
  @media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
  .card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius);
    padding: 22px; box-shadow: var(--shadow); }
  .card > h2 { margin-bottom: 16px; }

  .balance-card { background: linear-gradient(135deg, var(--brand), var(--brand-2)); color: #fff; border: 0;
    min-height: 200px; display: flex; flex-direction: column; justify-content: space-between; }
  .balance-card .muted { color: rgba(255,255,255,.8); }
  .balance-card .link-btn { color: #fff; }
  .balance-card .link-btn:hover { background: rgba(255,255,255,.15); }
  .balance-amount { font-size: clamp(2rem, 4vw, 2.6rem); font-weight: 750; letter-spacing: -.02em;
    font-variant-numeric: tabular-nums; margin: 10px 0; }
  .acct { font-size: .9rem; color: rgba(255,255,255,.88); }
  .acct .chip { background: rgba(255,255,255,.18); border-color: transparent; color: #fff; }
  .acct .chip:hover { background: rgba(255,255,255,.28); color: #fff; }

  /* ---------- Activity ---------- */
  .tools { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  .seg { display: inline-flex; background: var(--surface-2); border-radius: 12px; padding: 4px; gap: 4px; }
  .seg button { height: 34px; padding: 0 14px; border: 0; border-radius: 9px; background: transparent;
    color: var(--muted); font-weight: 600; }
  .seg button[aria-pressed="true"] { background: var(--surface); color: var(--text); box-shadow: 0 1px 3px rgba(15,23,42,.12); }
  #search { height: 38px; width: 220px; max-width: 100%; padding: 0 12px; border-radius: 10px; }

  .list { list-style: none; margin: 0; padding: 0; }
  .tx { display: flex; align-items: center; gap: 14px; padding: 14px 0; border-bottom: 1px solid var(--line); }
  .tx:last-child { border-bottom: 0; }
  .tx-icon { width: 40px; height: 40px; border-radius: 12px; display: grid; place-items: center;
    font-weight: 700; flex: none; }
  .tx-icon.in { background: var(--ok-bg); color: var(--ok); }
  .tx-icon.out { background: var(--surface-2); color: var(--text); }
  .tx-main { flex: 1; min-width: 0; display: grid; }
  .tx-main strong { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .tx-main span { font-size: .85rem; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .tx-amt { font-weight: 700; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .tx-amt.in { color: var(--ok); }
  .more { display: flex; justify-content: center; margin-top: 14px; }
  .skeleton-row { height: 58px; border-radius: 12px; margin: 8px 0;
    background: linear-gradient(90deg, var(--surface-2) 25%, var(--line) 50%, var(--surface-2) 75%);
    background-size: 200% 100%; animation: shimmer 1.2s infinite linear; }
  .empty { list-style: none; text-align: center; padding: 28px 12px; display: grid; justify-items: center; gap: 6px; }
  .empty-icon { font-size: 2rem; }

  /* ---------- Dialogs and drawer ---------- */
  .modal { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; padding: 20px;
    background: rgba(9,14,28,.5); backdrop-filter: blur(3px); animation: fade .15s ease; }
  .dialog { width: min(440px, 100%); background: var(--surface); border: 1px solid var(--line);
    border-radius: 22px; padding: 24px; box-shadow: 0 30px 80px rgba(0,0,0,.35);
    animation: pop .18s ease; display: grid; gap: 16px; }
  .drawer-wrap { place-items: stretch end; padding: 0; }
  .drawer { width: min(400px, 100%); height: 100%; background: var(--surface); padding: 24px; overflow: auto;
    display: grid; align-content: start; gap: 14px; border-left: 1px solid var(--line); animation: slide .22s ease; }
  .summary { display: grid; gap: 12px; margin: 0; }
  .summary > div { display: flex; justify-content: space-between; gap: 16px; padding-bottom: 12px;
    border-bottom: 1px solid var(--line); }
  .summary dt { color: var(--muted); }
  .summary dd { margin: 0; text-align: right; font-weight: 600; display: grid; }
  .summary dd small { color: var(--muted); font-weight: 400; }
  .summary .big { font-size: 1.4rem; font-variant-numeric: tabular-nums; }
  .actions { display: flex; justify-content: flex-end; gap: 10px; }
  #notice-list { display: grid; gap: 10px; }
  .notice { padding: 14px; border-radius: 14px; background: var(--surface-2); display: grid; gap: 4px; }
  .notice.unread { box-shadow: inset 3px 0 0 var(--brand); }
  .notice-head { display: flex; justify-content: space-between; gap: 10px; }
  .notice-head time { font-size: .8rem; color: var(--muted); white-space: nowrap; }

  /* ---------- Toasts ---------- */
  .toasts { position: fixed; right: 20px; bottom: 20px; display: grid; gap: 10px; z-index: 90;
    width: min(360px, calc(100% - 40px)); }
  .toast { background: var(--text); color: var(--bg); padding: 12px 16px; border-radius: 14px;
    box-shadow: 0 12px 30px rgba(0,0,0,.25); font-size: .92rem; animation: rise .25s ease;
    transition: opacity .35s ease, transform .35s ease; }
  .toast.success { background: var(--ok); color: #fff; }
  .toast.error { background: var(--bad); color: #fff; }
  .toast.out { opacity: 0; transform: translateY(8px); }

  /* ---------- Motion ---------- */
  @keyframes spin { to { transform: rotate(360deg); } }
  @keyframes shimmer { from { background-position: 200% 0; } to { background-position: -200% 0; } }
  @keyframes fade { from { opacity: 0; } }
  @keyframes pop { from { opacity: 0; transform: translateY(10px) scale(.98); } }
  @keyframes slide { from { transform: translateX(24px); opacity: 0; } }
  @keyframes rise { from { opacity: 0; transform: translateY(12px); } }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
  }

  /* ---------- Small screens ---------- */
  @media (max-width: 560px) {
    .topbar { padding: 10px 14px; }
    .user .link-btn { display: none; }
    .wrap { padding: 20px 14px 60px; }
    .card { padding: 18px; }
    .tools { width: 100%; }
    #search { width: 100%; }
    .auth-card { padding: 24px; }
  }
</style>
</head>
<body>

<a class="skip" href="#main">Skip to content</a>
<div id="offline" class="offline" role="status" hidden>You're offline. Reconnecting…</div>

<!-- ============ Sign in and create account ============ -->
<section id="login-view" class="auth">
  <div class="auth-card">
    <div class="logo">◆ NovaBank</div>
    <div>
      <h1 id="auth-title">Welcome back</h1>
      <p id="auth-sub" class="muted" style="margin-top:6px">Sign in to see your balance and send money.</p>
    </div>

    <form id="login-form" novalidate>
      <div class="field">
        <label for="li-user">Username</label>
        <input id="li-user" autocomplete="username" autocapitalize="none" spellcheck="false">
      </div>
      <div class="field">
        <label for="li-pass">Password</label>
        <div class="input-wrap">
          <input id="li-pass" type="password" autocomplete="current-password">
          <button type="button" id="toggle-pass" class="link-btn" aria-pressed="false" aria-label="Show password">Show</button>
        </div>
      </div>
      <p id="login-error" class="form-error" role="alert"></p>
      <button id="login-btn" class="btn primary block" type="submit">
        <span class="spinner" aria-hidden="true"></span>
        <span class="label">Sign in</span>
      </button>
    </form>

    <form id="signup-form" novalidate hidden>
      <div class="field">
        <label for="su-name">Full name</label>
        <input id="su-name" autocomplete="name" placeholder="Jane Doe">
        <p id="su-name-err" class="field-error" role="alert"></p>
      </div>
      <div class="field">
        <label for="su-user">Username</label>
        <input id="su-user" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder="jane_doe">
        <p class="hint">3 to 20 letters, numbers, or underscores.</p>
        <p id="su-user-err" class="field-error" role="alert"></p>
      </div>
      <div class="field">
        <label for="su-pass">Password</label>
        <input id="su-pass" type="password" autocomplete="new-password" placeholder="At least 8 characters">
        <p id="su-pass-err" class="field-error" role="alert"></p>
      </div>
      <div class="field">
        <label for="su-confirm">Confirm password</label>
        <input id="su-confirm" type="password" autocomplete="new-password">
        <p id="su-confirm-err" class="field-error" role="alert"></p>
      </div>
      <p id="signup-error" class="form-error" role="alert"></p>
      <button id="signup-btn" class="btn primary block" type="submit">
        <span class="spinner" aria-hidden="true"></span>
        <span class="label">Create account</span>
      </button>
    </form>

    <div class="auth-foot">
      <p id="login-switch" class="fine">New to NovaBank? <button type="button" id="to-signup" class="link-btn">Create an account</button></p>
      <p id="signup-switch" class="fine" hidden>Already have an account? <button type="button" id="to-login" class="link-btn">Sign in</button></p>
      <p class="fine">Passwords are stored as salted PBKDF2 hashes.</p>
    </div>
  </div>
</section>

<!-- ============ App ============ -->
<div id="app-view" hidden>
  <header class="topbar">
    <div class="brand">◆ NovaBank</div>
    <div class="top-actions">
      <button id="theme" class="icon-btn" type="button" aria-label="Toggle dark mode" title="Toggle dark mode">🌓</button>
      <button id="bell" class="icon-btn" type="button" aria-label="Notifications">
        🔔<span id="bell-badge" class="badge" hidden></span>
      </button>
      <div class="user">
        <span id="avatar" class="avatar" aria-hidden="true"></span>
        <button id="logout" class="link-btn" type="button">Sign out</button>
      </div>
    </div>
  </header>

  <main id="main" class="wrap">
    <section class="hero">
      <p id="today" class="eyebrow"></p>
      <h1 id="greeting">Welcome</h1>
    </section>

    <div class="grid">
      <section class="card balance-card" aria-labelledby="balance-label">
        <div class="row">
          <span id="balance-label" class="muted">Checking account</span>
          <button id="toggle-balance" class="link-btn" type="button" aria-pressed="false">Hide</button>
        </div>
        <p id="balance" class="balance-amount" data-cents="0" aria-live="polite"></p>
        <div class="row acct">
          <span>Account <strong id="acct-number"></strong></span>
          <button id="copy-acct" class="chip" type="button">Copy</button>
        </div>
      </section>

      <section class="card" aria-labelledby="send-title">
        <h2 id="send-title">Send money</h2>
        <form id="transfer-form" novalidate>
          <div class="field">
            <label for="to-account">Recipient account number</label>
            <input id="to-account" placeholder="NB-1002" autocomplete="off" spellcheck="false">
            <p id="to-hint" class="hint">Enter the recipient's account number, like NB-1002.</p>
            <p id="err-toAccount" class="field-error" role="alert"></p>
          </div>

          <div class="field">
            <label for="amount">Amount</label>
            <div class="input-wrap prefix">
              <span aria-hidden="true">$</span>
              <input id="amount" inputmode="decimal" placeholder="0.00" autocomplete="off">
            </div>
            <div class="chips" role="group" aria-label="Quick amounts">
              <button type="button" class="chip" data-amt="10">$10</button>
              <button type="button" class="chip" data-amt="25">$25</button>
              <button type="button" class="chip" data-amt="50">$50</button>
              <button type="button" class="chip" data-amt="100">$100</button>
            </div>
            <p id="max-hint" class="hint"></p>
            <p id="err-amount" class="field-error" role="alert"></p>
          </div>

          <div class="field">
            <label for="note">Note <span class="muted" style="font-weight:400">(optional)</span></label>
            <input id="note" maxlength="80" placeholder="What's it for?">
            <p id="err-note" class="field-error" role="alert"></p>
          </div>

          <button class="btn primary block" type="submit">Review transfer</button>
        </form>
      </section>
    </div>

    <section class="card" aria-labelledby="activity-title">
      <div class="row" style="flex-wrap:wrap;margin-bottom:16px">
        <h2 id="activity-title">Activity</h2>
        <div class="tools">
          <div class="seg" role="group" aria-label="Filter activity">
            <button type="button" data-filter="all" aria-pressed="true">All</button>
            <button type="button" data-filter="sent" aria-pressed="false">Sent</button>
            <button type="button" data-filter="received" aria-pressed="false">Received</button>
          </div>
          <input id="search" type="search" placeholder="Search name or note" aria-label="Search activity">
        </div>
      </div>
      <ul id="activity" class="list"></ul>
      <div class="more">
        <button id="more" class="btn ghost" type="button" hidden>Load more</button>
      </div>
    </section>
  </main>
</div>

<!-- ============ Confirm transfer ============ -->
<div id="confirm-modal" class="modal" hidden>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
    <h2 id="confirm-title">Confirm transfer</h2>
    <div id="confirm-body"></div>
    <p id="confirm-error" class="form-error" role="alert"></p>
    <div class="actions">
      <button class="btn ghost" type="button" data-close>Cancel</button>
      <button id="confirm-send" class="btn primary" type="button" data-autofocus>
        <span class="spinner" aria-hidden="true"></span>
        <span class="label">Send money</span>
      </button>
    </div>
  </div>
</div>

<!-- ============ Notifications drawer ============ -->
<div id="notif-drawer" class="modal drawer-wrap" hidden>
  <aside class="drawer" role="dialog" aria-modal="true" aria-labelledby="notif-title">
    <div class="row">
      <h2 id="notif-title">Notifications</h2>
      <button class="icon-btn" type="button" data-close aria-label="Close notifications">✕</button>
    </div>
    <button id="mark-read" class="link-btn" type="button" style="justify-self:start">Mark all as read</button>
    <ul id="notice-list" class="list"></ul>
  </aside>
</div>

<div id="toasts" class="toasts" aria-live="polite"></div>

<script>
const API = "/api";
const KEY = { token: "nb.token", theme: "nb.theme", hide: "nb.hideBalance" };
const AMOUNT_RE = /^[0-9]+([.][0-9]{1,2})?$/;
const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const FIELDS = { toAccount: "#to-account", amount: "#amount", note: "#note" };
const SU = { name: "#su-name", username: "#su-user", password: "#su-pass", confirm: "#su-confirm" };

/* Storage that never throws. Some browsers block localStorage in private
   mode, sandboxed iframes, and embedded previews. */
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* storage unavailable */ } },
  remove(k) { try { localStorage.removeItem(k); } catch { /* ignore */ } },
};

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const usd = (cents) => (cents / 100).toLocaleString("en-US", { style: "currency", currency: "USD" });
const greeting = () => {
  const h = new Date().getHours();
  return h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
};
const timeLabel = (iso) => {
  const d = new Date(iso), now = new Date();
  return d.toDateString() === now.toDateString()
    ? d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })
    : d.toLocaleDateString([], { month: "short", day: "numeric" });
};
const debounce = (fn, ms) => {
  let timer;
  return (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), ms); };
};

const state = {
  token: store.get(KEY.token),
  profile: null,
  filter: "all", query: "", page: 0, hasMore: false, rows: [], listSeq: 0,
  notices: [], seenNotices: new Set(), noticesReady: false,
  lookup: null, lookupSeq: 0,
  draft: null, draftSig: null, idemKey: null,
  activeModal: null, lastFocus: null, pollTimer: null,
};

/* ---------- API ---------- */
async function api(path, { method = "GET", body, headers = {}, auth = true } = {}) {
  const h = { ...headers };
  if (body !== undefined) h["Content-Type"] = "application/json";
  if (auth && state.token) h["Authorization"] = "Bearer " + state.token;

  let res;
  try {
    res = await fetch(API + path, {
      method, headers: h, body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    setOnline(false);
    throw new Error("Can't reach NovaBank right now. We'll keep trying.");
  }
  setOnline(true);

  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && auth) {
    signOut(true);
    throw new Error("Your session has ended. Please sign in again.");
  }
  if (!res.ok) {
    const err = new Error(data.error || "Something went wrong. Please try again.");
    err.status = res.status;
    err.fields = data.fields || {};
    throw err;
  }
  return data;
}

function setOnline(ok) { $("#offline").hidden = ok; }

/* ---------- Helpers ---------- */
function setBusy(btn, busy, label) {
  btn.disabled = busy;
  btn.classList.toggle("loading", busy);
  btn.querySelector(".label").textContent = label;
}

function toast(message, type = "info") {
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.setAttribute("role", type === "error" ? "alert" : "status");
  el.textContent = message;
  $("#toasts").append(el);
  setTimeout(() => el.classList.add("out"), 3500);
  setTimeout(() => el.remove(), 4000);
}

/* ---------- Dialogs ---------- */
function openModal(el) {
  state.lastFocus = document.activeElement;
  state.activeModal = el;
  el.hidden = false;
  const target = el.querySelector("[data-autofocus]") || el.querySelector("button, input");
  if (target) target.focus();
}

function closeModal() {
  if (!state.activeModal) return;
  state.activeModal.hidden = true;
  state.activeModal = null;
  if (state.lastFocus && state.lastFocus.focus) state.lastFocus.focus();
}

document.addEventListener("keydown", (e) => {
  const m = state.activeModal;
  if (!m) return;
  if (e.key === "Escape") { closeModal(); return; }
  if (e.key !== "Tab") return;
  const items = $$("button:not([disabled]), input, select, textarea", m);
  if (!items.length) return;
  const first = items[0], last = items[items.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
});

/* ---------- Views ---------- */
function showAuthMode(mode) {
  const signup = mode === "signup";
  $("#login-form").hidden = signup;
  $("#signup-form").hidden = !signup;
  $("#login-switch").hidden = signup;
  $("#signup-switch").hidden = !signup;
  $("#auth-title").textContent = signup ? "Create your account" : "Welcome back";
  $("#auth-sub").textContent = signup
    ? "Open a NovaBank account in under a minute."
    : "Sign in to see your balance and send money.";
  $("#login-error").textContent = "";
  $("#signup-error").textContent = "";
  showSignupErrors({});
  (signup ? $("#su-name") : $("#li-user")).focus();
}

function showLogin() {
  stopPolling();
  $("#app-view").hidden = true;
  $("#login-view").hidden = false;
  showAuthMode("login");
}

function showApp() {
  $("#login-view").hidden = true;
  $("#app-view").hidden = false;
  renderProfile();
  Promise.allSettled([loadTransfers(true), loadNotices(true), refreshProfile()]);
  startPolling();
}

async function signOut(expired = false) {
  if (state.token && !expired) {
    try { await api("/auth/logout", { method: "POST" }); } catch { /* ignore */ }
  }
  store.remove(KEY.token);
  state.token = null;
  state.profile = null;
  state.rows = [];
  state.notices = [];
  state.seenNotices = new Set();
  state.noticesReady = false;
  state.draft = null;
  state.idemKey = null;
  closeModal();
  resetTransferForm();
  showLogin();
  if (expired) toast("Your session ended. Please sign in again.", "info");
}

function startSession(data, message) {
  state.token = data.token;
  store.set(KEY.token, data.token);
  state.profile = data.profile;
  showApp();
  if (message) toast(message, "success");
}

/* ---------- Sign in ---------- */
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("#li-user").value.trim().toLowerCase();
  const password = $("#li-pass").value;
  const errEl = $("#login-error");
  errEl.textContent = "";

  if (!username || !password) {
    errEl.textContent = "Enter your username and password.";
    return;
  }

  const btn = $("#login-btn");
  setBusy(btn, true, "Signing in…");
  try {
    const data = await api("/auth/login", { method: "POST", body: { username, password }, auth: false });
    $("#li-pass").value = "";
    startSession(data);
  } catch (err) {
    if (err.status === 404) {
      // No account for this username: send the person to sign-up with the name prefilled.
      $("#su-user").value = username;
      showAuthMode("signup");
      $("#signup-error").textContent = "No account found for that username. Create one below.";
    } else {
      errEl.textContent = err.message;
      $("#li-pass").select();
    }
  } finally {
    setBusy(btn, false, "Sign in");
  }
});

$("#toggle-pass").addEventListener("click", () => {
  const input = $("#li-pass");
  const btn = $("#toggle-pass");
  const reveal = input.type === "password";
  input.type = reveal ? "text" : "password";
  btn.textContent = reveal ? "Hide" : "Show";
  btn.setAttribute("aria-pressed", String(reveal));
  btn.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
});

$("#to-signup").addEventListener("click", () => showAuthMode("signup"));
$("#to-login").addEventListener("click", () => showAuthMode("login"));

/* ---------- Create account ---------- */
function showSignupErrors(errs) {
  Object.keys(SU).forEach((key) => {
    $(SU[key] + "-err").textContent = errs[key] || "";
    $(SU[key]).setAttribute("aria-invalid", errs[key] ? "true" : "false");
  });
  const first = Object.keys(SU).find((k) => errs[k]);
  if (first) $(SU[first]).focus();
}

$("#signup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = $("#su-name").value.trim();
  const username = $("#su-user").value.trim().toLowerCase();
  const password = $("#su-pass").value;
  const confirm = $("#su-confirm").value;
  $("#signup-error").textContent = "";

  const errs = {};
  if (name.length < 2) errs.name = "Enter your full name.";
  if (!USERNAME_RE.test(username)) errs.username = "Use 3 to 20 letters, numbers, or underscores.";
  if (password.length < 8) errs.password = "Use at least 8 characters.";
  if (confirm !== password) errs.confirm = "Passwords don't match.";
  showSignupErrors(errs);
  if (Object.keys(errs).length) return;

  const btn = $("#signup-btn");
  setBusy(btn, true, "Creating account…");
  try {
    const data = await api("/auth/register", {
      method: "POST", body: { name, username, password }, auth: false,
    });
    $("#su-pass").value = "";
    $("#su-confirm").value = "";
    startSession(data, `Welcome to NovaBank, ${data.profile.name.split(" ")[0]}! Your account number is ${data.profile.accountNumber}.`);
  } catch (err) {
    if (err.status === 409) {
      showSignupErrors({ username: err.message });
    } else {
      $("#signup-error").textContent = err.message;
    }
  } finally {
    setBusy(btn, false, "Create account");
  }
});

$("#logout").addEventListener("click", () => signOut());

/* ---------- Profile and balance ---------- */
async function refreshProfile() {
  state.profile = await api("/me");
  renderProfile();
}

function renderProfile() {
  const p = state.profile;
  if (!p) return;
  $("#greeting").textContent = `${greeting()}, ${p.name.split(" ")[0]}`;
  $("#avatar").textContent = p.name.charAt(0);
  $("#acct-number").textContent = p.accountNumber;
  $("#balance").dataset.cents = String(p.balanceCents);
  $("#max-hint").textContent = `Available balance: ${usd(p.balanceCents)}`;
  paintBalance();
}

function paintBalance() {
  const hidden = store.get(KEY.hide) === "1";
  const cents = Number($("#balance").dataset.cents || 0);
  const btn = $("#toggle-balance");
  $("#balance").textContent = hidden ? "••••••" : usd(cents);
  btn.textContent = hidden ? "Show" : "Hide";
  btn.setAttribute("aria-pressed", String(hidden));
  btn.setAttribute("aria-label", hidden ? "Show balance" : "Hide balance");
}

$("#toggle-balance").addEventListener("click", () => {
  const hidden = store.get(KEY.hide) === "1";
  store.set(KEY.hide, hidden ? "0" : "1");
  paintBalance();
});

$("#copy-acct").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(state.profile.accountNumber);
    toast("Account number copied.", "success");
  } catch {
    toast("Copying isn't available here. Select the number instead.", "info");
  }
});

/* ---------- Activity ---------- */
async function loadTransfers(reset) {
  const seq = ++state.listSeq;
  if (reset) {
    state.page = 0;
    state.rows = [];
    renderActivity(true);
  }
  const qs = new URLSearchParams({
    filter: state.filter, q: state.query, page: String(state.page), size: "8",
  });
  try {
    const data = await api("/transfers?" + qs.toString());
    if (seq !== state.listSeq) return;
    state.rows = reset ? data.items : state.rows.concat(data.items);
    state.hasMore = data.hasMore;
  } catch (err) {
    if (seq !== state.listSeq) return;
    if (!reset) state.page = Math.max(0, state.page - 1);
    toast(err.message, "error");
  } finally {
    if (seq === state.listSeq) renderActivity(false);
  }
}

function renderActivity(loading) {
  const list = $("#activity");
  $("#more").disabled = loading;

  if (loading && !state.rows.length) {
    list.innerHTML = Array.from({ length: 4 }, () =>
      '<li class="skeleton-row" aria-hidden="true"></li>').join("");
    $("#more").hidden = true;
    return;
  }

  if (!state.rows.length) {
    const filtered = state.filter !== "all" || state.query !== "";
    list.innerHTML = `
      <li class="empty">
        <div class="empty-icon" aria-hidden="true">${filtered ? "🔍" : "🧾"}</div>
        <p><strong>${filtered ? "No matching transfers" : "No activity yet"}</strong></p>
        <p class="muted">${filtered ? "Try a different filter or search." : "Money you send and receive will show up here."}</p>
      </li>`;
  } else {
    const me = state.profile?.accountNumber;
    list.innerHTML = state.rows.map((t) => {
      const sent = t.fromAccount === me;
      const who = sent ? `To ${esc(t.toName)}` : `From ${esc(t.fromName)}`;
      const note = t.note ? esc(t.note) : (sent ? "Transfer sent" : "Transfer received");
      return `
        <li class="tx">
          <span class="tx-icon ${sent ? "out" : "in"}" aria-hidden="true">${sent ? "↑" : "↓"}</span>
          <div class="tx-main">
            <strong>${who}</strong>
            <span>${note} · ${timeLabel(t.at)}</span>
          </div>
          <span class="tx-amt ${sent ? "" : "in"}">${sent ? "−" : "+"}${usd(t.cents)}</span>
        </li>`;
    }).join("");
  }
  $("#more").hidden = !state.hasMore;
}

$$(".seg button").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.filter = btn.dataset.filter;
    $$(".seg button").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
    loadTransfers(true);
  });
});

$("#search").addEventListener("input", debounce(() => {
  state.query = $("#search").value.trim();
  loadTransfers(true);
}, 300));

$("#more").addEventListener("click", () => {
  state.page += 1;
  loadTransfers(false);
});

/* ---------- Notifications ---------- */
async function loadNotices(silent = false) {
  const data = await api("/notifications");
  const fresh = data.filter((n) => !n.read && !state.seenNotices.has(n.id));
  if (state.noticesReady && !silent) {
    fresh.forEach((n) => toast(`${n.title}: ${n.body}`, "info"));
  }
  data.forEach((n) => state.seenNotices.add(n.id));
  state.noticesReady = true;
  state.notices = data;
  renderNotices();
}

function renderNotices() {
  const unread = state.notices.filter((n) => !n.read).length;
  const badge = $("#bell-badge");
  badge.hidden = unread === 0;
  badge.textContent = unread > 9 ? "9+" : String(unread);
  $("#bell").setAttribute("aria-label", unread ? `Notifications, ${unread} unread` : "Notifications");
  $("#mark-read").disabled = unread === 0;

  $("#notice-list").innerHTML = state.notices.length
    ? state.notices.map((n) => `
        <li class="notice${n.read ? "" : " unread"}">
          <div class="notice-head"><strong>${esc(n.title)}</strong><time>${timeLabel(n.at)}</time></div>
          <p class="muted">${esc(n.body)}</p>
        </li>`).join("")
    : `<li class="empty"><p class="muted">You're all caught up.</p></li>`;
}

$("#bell").addEventListener("click", () => {
  openModal($("#notif-drawer"));
  loadNotices(true).catch(() => {});
});

$("#mark-read").addEventListener("click", async () => {
  try {
    await api("/notifications/read-all", { method: "POST" });
    await loadNotices(true);
  } catch (err) {
    toast(err.message, "error");
  }
});

/* ---------- Transfer form ---------- */
const lookupPayee = debounce(async () => {
  const seq = ++state.lookupSeq;
  const raw = $("#to-account").value.trim().toUpperCase();
  const hint = $("#to-hint");
  state.lookup = null;

  if (!raw) {
    setHint(hint, "Enter the recipient's account number, like NB-1002.", "");
    return;
  }
  if (raw === state.profile?.accountNumber) {
    setHint(hint, "That's your own account. Choose someone else.", "bad");
    return;
  }

  setHint(hint, "Looking up account…", "");
  try {
    const payee = await api("/accounts/lookup?number=" + encodeURIComponent(raw));
    if (seq !== state.lookupSeq) return;
    state.lookup = payee;
    setHint(hint, `✓ ${payee.name} · ${payee.accountNumber}`, "ok");
  } catch (err) {
    if (seq !== state.lookupSeq) return;
    setHint(hint, err.message, "bad");
  }
}, 350);

function setHint(el, text, tone) {
  el.textContent = text;
  el.className = "hint" + (tone ? " " + tone : "");
}

function readDraft() {
  const amountText = $("#amount").value.trim();
  return {
    toAccount: $("#to-account").value.trim().toUpperCase(),
    amountText,
    cents: AMOUNT_RE.test(amountText) ? Math.round(Number(amountText) * 100) : 0,
    note: $("#note").value.trim(),
  };
}

function validateDraft(d) {
  const errs = {};
  if (!d.toAccount) {
    errs.toAccount = "Enter the recipient's account number.";
  } else if (!state.lookup || state.lookup.accountNumber !== d.toAccount) {
    errs.toAccount = "We couldn't confirm this account. Check the number.";
  }

  if (!AMOUNT_RE.test(d.amountText) || d.cents <= 0) {
    errs.amount = "Enter an amount like 25 or 25.50.";
  } else if (d.cents > 1000000) {
    errs.amount = "Transfers are limited to $10,000.00 at a time.";
  } else if (d.cents > state.profile.balanceCents) {
    errs.amount = "That's more than your available balance.";
  }

  if (d.note.length > 80) errs.note = "Keep notes under 80 characters.";
  return errs;
}

function clearError(name) {
  const msg = $("#err-" + name);
  if (msg) msg.textContent = "";
  const input = $(FIELDS[name]);
  if (input) input.setAttribute("aria-invalid", "false");
}

function showFieldErrors(errs) {
  Object.keys(FIELDS).forEach((name) => {
    if (errs[name]) {
      $("#err-" + name).textContent = errs[name];
      $(FIELDS[name]).setAttribute("aria-invalid", "true");
    } else {
      clearError(name);
    }
  });
  const first = Object.keys(FIELDS).find((k) => errs[k]);
  if (first) $(FIELDS[first]).focus();
}

function resetTransferForm() {
  $("#transfer-form").reset();
  state.lookup = null;
  setHint($("#to-hint"), "Enter the recipient's account number, like NB-1002.", "");
  showFieldErrors({});
}

$("#to-account").addEventListener("input", () => { clearError("toAccount"); lookupPayee(); });
$("#amount").addEventListener("input", () => clearError("amount"));
$("#note").addEventListener("input", () => clearError("note"));

$("#amount").addEventListener("blur", () => {
  const v = $("#amount").value.trim();
  if (AMOUNT_RE.test(v)) $("#amount").value = Number(v).toFixed(2);
});

$$(".chip[data-amt]").forEach((chip) => {
  chip.addEventListener("click", () => {
    $("#amount").value = Number(chip.dataset.amt).toFixed(2);
    clearError("amount");
    $("#amount").focus();
  });
});

$("#transfer-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const d = readDraft();
  const errs = validateDraft(d);
  showFieldErrors(errs);
  if (Object.values(errs).some(Boolean)) return;
  openConfirm(d);
});

function openConfirm(d) {
  const sig = JSON.stringify(d);
  if (sig !== state.draftSig) {
    state.idemKey = null;   // a new transfer gets a new key; a retry keeps the old one
    state.draftSig = sig;
  }
  state.draft = d;
  $("#confirm-body").innerHTML = `
    <dl class="summary">
      <div><dt>To</dt><dd>${esc(state.lookup.name)}<small>${esc(state.lookup.accountNumber)}</small></dd></div>
      <div><dt>Amount</dt><dd class="big">${usd(d.cents)}</dd></div>
      <div><dt>Note</dt><dd>${d.note ? esc(d.note) : "—"}</dd></div>
      <div><dt>Balance after</dt><dd>${usd(state.profile.balanceCents - d.cents)}</dd></div>
    </dl>`;
  $("#confirm-error").textContent = "";
  openModal($("#confirm-modal"));
}

async function submitTransfer() {
  const d = state.draft;
  if (!d) return;
  const btn = $("#confirm-send");
  const payee = state.lookup ? state.lookup.name : "the recipient";

  setBusy(btn, true, "Sending…");
  $("#confirm-error").textContent = "";
  state.idemKey = state.idemKey || crypto.randomUUID();

  try {
    await api("/transfers", {
      method: "POST",
      headers: { "Idempotency-Key": state.idemKey },
      body: { toAccount: d.toAccount, amount: d.amountText, note: d.note },
    });
    state.idemKey = null;
    state.draft = null;
    state.draftSig = null;
    closeModal();
    resetTransferForm();
    toast(`Sent ${usd(d.cents)} to ${payee}.`, "success");
    await Promise.allSettled([refreshProfile(), loadTransfers(true), loadNotices(true)]);
  } catch (err) {
    $("#confirm-error").textContent = err.message;
  } finally {
    setBusy(btn, false, "Send money");
  }
}

$("#confirm-send").addEventListener("click", submitTransfer);

/* ---------- Dialog wiring ---------- */
$$(".modal").forEach((m) => m.addEventListener("click", (e) => { if (e.target === m) closeModal(); }));
$$("[data-close]").forEach((b) => b.addEventListener("click", closeModal));

/* ---------- Theme ---------- */
$("#theme").addEventListener("click", () => {
  const set = document.documentElement.dataset.theme;
  const dark = set ? set === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  const next = dark ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  store.set(KEY.theme, next);
});

/* ---------- Polling ---------- */
function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(() => {
    if (document.hidden || !state.token) return;
    refreshProfile().catch(() => {});
    loadNotices(false).catch(() => {});
  }, 8000);
}

function stopPolling() {
  clearInterval(state.pollTimer);
  state.pollTimer = null;
}

/* ---------- Start ---------- */
$("#today").textContent = new Date().toLocaleDateString([], { weekday: "long", month: "long", day: "numeric" });

(async function init() {
  if (!state.token) { showLogin(); return; }
  try {
    state.profile = await api("/me");
    showApp();
  } catch {
    showLogin();
  }
})();
</script>
</body>
</html>
""";
}
