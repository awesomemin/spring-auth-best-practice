package awesomemin.springauthbestpractice.example.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ExampleController {

    /**
     * 공개 엔드포인트 예시
     */
    @GetMapping("/example/public")
    public PublicExampleResponse publicEndpoint() {
        return new PublicExampleResponse(
                "This endpoint is public.",
                "Sign up/login first, then call /example/protected with Bearer access token."
        );
    }

    /**
     * 보호 엔드포인트 예시
     */
    @GetMapping("/example/protected")
    @PreAuthorize("isAuthenticated()")
    public ProtectedExampleResponse protectedEndpoint(@AuthenticationPrincipal Jwt jwt) {
        return new ProtectedExampleResponse(
                "This endpoint is protected.",
                Long.valueOf(jwt.getSubject()),
                jwt.getClaimAsString("role")
        );
    }

    public record PublicExampleResponse(String message, String howToLogin) {
    }

    public record ProtectedExampleResponse(String message, Long userId, String role) {
    }
}