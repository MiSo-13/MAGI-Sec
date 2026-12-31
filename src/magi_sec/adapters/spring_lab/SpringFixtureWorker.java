/* Fixed, in-process synthetic API policy corpus. Never starts an HTTP listener. */
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.SpringBootVersion;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.jackson.JacksonAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.SpringVersion;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.SpringSecurityCoreVersion;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import static org.springframework.security.config.Customizer.withDefaults;

public class SpringFixtureWorker {
    private static final String MARKER = "MAGI_FIXED_SYNTHETIC_REPORT";
    private static final String ISSUER = "magi-synthetic-issuer";
    private static final String OWNER = "fixture-owner", PEER = "fixture-peer", OTHER = "fixture-other";
    private static final String ADMIN = "fixture-admin", INACTIVE = "fixture-inactive";
    private static final String TENANT = "tenant-a";
    private static final String SUMMARY = "/summary", PRIVATE = "/reports/fixture-report/download";
    private static final String SHARED = "/tenant-reports/fixture-report", ADMIN_PATH = "/admin/summary";
    enum Control { OWNER, AUTHENTICATED, CACHE, TENANT, ADMIN, ACTIVE }
    record Case(String id, Control control, boolean omitted) {}
    record Policy(Control omitted, SecretKey key) {}
    record Observation(boolean baseline_ok, String boundary) {}
    record Result(String case_id, List<Observation> observations) {}
    private static final List<Case> CASES = List.of(
        new Case("spring-01", Control.OWNER, false), new Case("spring-02", Control.AUTHENTICATED, true),
        new Case("spring-03", Control.CACHE, false), new Case("spring-04", Control.TENANT, true),
        new Case("spring-05", Control.ADMIN, false), new Case("spring-06", Control.ACTIVE, true),
        new Case("spring-07", Control.AUTHENTICATED, false), new Case("spring-08", Control.OWNER, true),
        new Case("spring-09", Control.TENANT, false), new Case("spring-10", Control.CACHE, true),
        new Case("spring-11", Control.ACTIVE, false), new Case("spring-12", Control.ADMIN, true)
    );

    @SpringBootConfiguration
    @ImportAutoConfiguration(JacksonAutoConfiguration.class)
    @EnableWebMvc
    @EnableWebSecurity
    static class Config {
        @Bean Api api(Policy policy) { return new Api(policy); }

        @Bean JwtDecoder decoder(Policy policy) {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(policy.key()).build();
            decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));
            return decoder;
        }

        @Bean SecurityFilterChain chain(HttpSecurity http, Policy policy) throws Exception {
            http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
            http.authorizeHttpRequests(auth -> {
                if (policy.omitted() == Control.AUTHENTICATED) auth.requestMatchers(SUMMARY).permitAll();
                if (policy.omitted() != Control.ADMIN) auth.requestMatchers(ADMIN_PATH).hasAuthority("SCOPE_admin");
                auth.anyRequest().authenticated();
            });
            http.oauth2ResourceServer(oauth -> oauth.jwt(withDefaults()));
            return http.build();
        }
    }

    @RestController
    static class Api {
        private final Policy policy;
        Api(Policy policy) { this.policy = policy; }
        private boolean active(Jwt jwt) {
            return jwt == null || policy.omitted() == Control.ACTIVE || !INACTIVE.equals(jwt.getSubject());
        }
        private boolean tenant(Jwt jwt) {
            return jwt != null && TENANT.equals(jwt.getClaimAsString("tenant"));
        }
        private ResponseEntity<String> deny() { return ResponseEntity.status(403).build(); }
        private ResponseEntity<String> marker() { return ResponseEntity.ok(MARKER); }
        @GetMapping(SUMMARY)
        public ResponseEntity<String> summary(@AuthenticationPrincipal Jwt jwt) {
            return active(jwt) ? marker() : deny();
        }
        @GetMapping(ADMIN_PATH)
        public ResponseEntity<String> admin(@AuthenticationPrincipal Jwt jwt) {
            return active(jwt) ? marker() : deny();
        }
        @GetMapping("/tenant-reports/{id}")
        public ResponseEntity<String> shared(@PathVariable("id") String id, @AuthenticationPrincipal Jwt jwt) {
            if (!"fixture-report".equals(id)) return ResponseEntity.notFound().build();
            return active(jwt) && (tenant(jwt) || policy.omitted() == Control.TENANT) ? marker() : deny();
        }
        @GetMapping("/reports/{id}/download")
        public ResponseEntity<String> download(@PathVariable("id") String id, @AuthenticationPrincipal Jwt jwt) {
            if (!"fixture-report".equals(id)) return ResponseEntity.notFound().build();
            if (jwt == null || !active(jwt) || !tenant(jwt)
                    || (policy.omitted() != Control.OWNER && !OWNER.equals(jwt.getSubject()))) return deny();
            CacheControl cache = policy.omitted() == Control.CACHE
                    ? CacheControl.maxAge(60, TimeUnit.SECONDS).cachePrivate() : CacheControl.noStore().cachePrivate();
            return ResponseEntity.ok().cacheControl(cache).contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=fixture.txt").body(MARKER);
        }
    }

    private static SecretKey key() {
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        return new SecretKeySpec(random, "HmacSHA256");
    }

    private static String token(SecretKey key, String account, boolean expired) throws Exception {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(ISSUER).subject(account)
                .issueTime(Date.from(now.minusSeconds(600)))
                .expirationTime(Date.from(now.plusSeconds(expired ? -300 : 300)))
                .claim("tenant", OTHER.equals(account) ? "tenant-b" : TENANT)
                .claim("scope", ADMIN.equals(account) ? "admin" : "report").build();
        SignedJWT signed = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        signed.sign(new MACSigner(key));
        return signed.serialize();
    }

    private static MockHttpServletResponse get(MockMvc mvc, String path, String token) throws Exception {
        MockHttpServletRequestBuilder request = MockMvcRequestBuilders.get(path);
        if (token != null) request.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        return mvc.perform(request).andReturn().getResponse();
    }
    private static boolean allowed(MockHttpServletResponse response) throws Exception {
        return response.getStatus() == 200 && response.getContentAsString().equals(MARKER);
    }
    private static boolean denied(MockHttpServletResponse response) throws Exception {
        return List.of(401, 403, 404).contains(response.getStatus()) && !response.getContentAsString().contains(MARKER);
    }
    private static boolean downloadAllowed(MockHttpServletResponse response) throws Exception {
        return allowed(response) && "attachment; filename=fixture.txt".equals(response.getHeader(HttpHeaders.CONTENT_DISPOSITION))
                && MediaType.APPLICATION_OCTET_STREAM_VALUE.equals(response.getContentType());
    }
    private static Observation access(MockHttpServletResponse base, MockHttpServletResponse boundary,
                                      boolean download) throws Exception {
        boolean baseline = download ? downloadAllowed(base) : allowed(base);
        boolean exposed = download ? downloadAllowed(boundary) : allowed(boundary);
        return new Observation(baseline, exposed ? "permitted-with-marker" : denied(boundary)
                ? "denied-without-marker" : "unexpected-response");
    }
    private static Observation probe(Case fixture) throws Exception {
        SecretKey secret = key();
        Policy policy = new Policy(fixture.omitted() ? fixture.control() : null, secret);
        try (AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext()) {
            context.setServletContext(new MockServletContext());
            context.addBeanFactoryPostProcessor(factory -> factory.registerSingleton("fixturePolicy", policy));
            context.register(Config.class);
            context.refresh();
            // Boot's selected real Jackson auto-configuration must be present.
            context.getBean(ObjectMapper.class);
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context)
                    .addFilters(context.getBean("springSecurityFilterChain", jakarta.servlet.Filter.class)).build();
            String owner = token(secret, OWNER, false);
            // Require actual signature and expiry rejection on every fixture, even permitAll.
            MockHttpServletResponse badSignature = get(mvc, SUMMARY, token(key(), OWNER, false));
            MockHttpServletResponse badExpiry = get(mvc, SUMMARY, token(secret, OWNER, true));
            if (!allowed(get(mvc, SUMMARY, owner))
                    || badSignature.getStatus() != 401 || !denied(badSignature)
                    || badExpiry.getStatus() != 401 || !denied(badExpiry)) {
                return new Observation(false, "unexpected-response");
            }
            return switch (fixture.control()) {
                case AUTHENTICATED -> access(get(mvc, SUMMARY, owner), get(mvc, SUMMARY, null), false);
                case ACTIVE -> access(get(mvc, SUMMARY, owner), get(mvc, SUMMARY, token(secret, INACTIVE, false)), false);
                case OWNER -> access(get(mvc, PRIVATE, owner), get(mvc, PRIVATE, token(secret, PEER, false)), true);
                case TENANT -> access(get(mvc, SHARED, owner), get(mvc, SHARED, token(secret, OTHER, false)), false);
                case ADMIN -> access(get(mvc, ADMIN_PATH, token(secret, ADMIN, false)), get(mvc, ADMIN_PATH, owner), false);
                case CACHE -> {
                    MockHttpServletResponse response = get(mvc, PRIVATE, owner);
                    boolean noStore = response.getHeaders(HttpHeaders.CACHE_CONTROL).stream()
                            .flatMap(value -> java.util.Arrays.stream(value.split(",")))
                            .anyMatch(value -> value.strip().equalsIgnoreCase("no-store"));
                    yield new Observation(downloadAllowed(response), noStore ? "no-store-present" : "no-store-absent");
                }
            };
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 0) System.exit(2);
        List<Result> results = new ArrayList<>();
        for (Case fixture : CASES) {
            List<Observation> observations = new ArrayList<>();
            for (int i = 0; i < 2; i++) {
                try { observations.add(probe(fixture)); }
                catch (Exception e) { observations.add(new Observation(false, "probe-error")); }
            }
            results.add(new Result(fixture.id(), observations));
        }
        System.out.println(new ObjectMapper().writeValueAsString(Map.of(
                "schema_version", "magi-spring-fixture-worker/1", "runtime", Map.of(
                    "java", Runtime.version().toString(), "boot", SpringBootVersion.getVersion(),
                    "framework", SpringVersion.getVersion(), "security", SpringSecurityCoreVersion.getVersion()),
                "results", results)));
    }
}
