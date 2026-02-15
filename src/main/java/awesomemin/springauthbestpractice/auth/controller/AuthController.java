package awesomemin.springauthbestpractice.auth.controller;

import awesomemin.springauthbestpractice.auth.entity.User;
import awesomemin.springauthbestpractice.auth.repository.UserRepository;
import awesomemin.springauthbestpractice.auth.service.RefreshTokenService;
import awesomemin.springauthbestpractice.auth.service.TokenService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;
    private final RefreshTokenService refreshTokenService;

    @PostMapping("/signup")
    public ResponseEntity<Void> signup(@Valid @RequestBody SignUpRequest req) {
        if (userRepository.existsByEmail(req.email())) {
            return ResponseEntity.status(HttpStatus.CONFLICT).build();
        }
        String hash = passwordEncoder.encode(req.password());
        userRepository.save(new User(req.email(), hash, "USER"));
        return ResponseEntity.status(HttpStatus.CREATED).build();
    }

    @PostMapping("/login")
    public ResponseEntity<TokenPairResponse> login(@Valid @RequestBody LoginRequest req) {
        User user = userRepository.findByEmail(req.email())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));

        if (!passwordEncoder.matches(req.password(), user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }

        String accessToken = tokenService.issueAccessToken(user.getId(), user.getRole());
        String refreshToken = refreshTokenService.issueRefreshToken(user.getId(), user.getRole());

        return ResponseEntity.ok(new TokenPairResponse(accessToken, refreshToken));
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenPairResponse> refresh(@Valid @RequestBody RefreshRequest req) {
        var rotated = refreshTokenService.rotate(req.refreshToken());

        User user = userRepository.findById(rotated.userId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));

        String newAccessToken = tokenService.issueAccessToken(user.getId(), user.getRole());
        String newRefreshToken = rotated.newRefreshToken();

        return ResponseEntity.ok(new TokenPairResponse(newAccessToken, newRefreshToken));
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    public MeResponse me(@AuthenticationPrincipal Jwt jwt) {
        Long userId = Long.valueOf(jwt.getSubject());
        String role = jwt.getClaimAsString("role");
        return new MeResponse(userId, role);
    }

    public record SignUpRequest(@Email @NotBlank String email, @NotBlank String password) {
    }

    public record LoginRequest(@Email @NotBlank String email, @NotBlank String password) {
    }

    public record TokenPairResponse(String accessToken, String refreshToken) {
    }

    public record RefreshRequest(@NotBlank String refreshToken) {
    }

    public record MeResponse(Long userId, String role) {
    }
}