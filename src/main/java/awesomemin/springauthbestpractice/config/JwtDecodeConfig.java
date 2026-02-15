package awesomemin.springauthbestpractice.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

@Configuration
public class JwtDecodeConfig {

    /**
     * JWT가 유효한지 검사하는 역할을 하는 메서드
     * 1) Parameter: @Value() String secret
     * application.yml에 적어둔 secret key 문자열을 가져옴
     * 2) SecretKeySpec(...)
     * 문자열 secret key를 객체 형태로 가공하는 메서드임
     * "HmacSHA256"은 표쥰 대칭키 알고리즘임.
     * 3) NimbusJwtDecoder.withSecretKey(key).build()
     * Spring Security가 내부적으로 사용하는 JWT Decoder를 생성함
     * 클라이언트가 토큰을 보내면 자동으로 이 Decoder를 이용해 토큰을 검증
     */
    @Bean
    JwtDecoder jwtDecoder(@Value("${security.jwt.secret}") String secret) {
        SecretKey key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        return NimbusJwtDecoder.withSecretKey(key)
                .macAlgorithm(MacAlgorithm.HS256)
                .build();
    }

}
