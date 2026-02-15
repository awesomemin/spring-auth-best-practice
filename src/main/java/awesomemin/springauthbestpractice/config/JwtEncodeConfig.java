package awesomemin.springauthbestpractice.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

@Configuration
public class JwtEncodeConfig {

    /**
     * JWT를 생성하는 역할을 하는 메서드
     * 1) Parameter: @Value() String secret
     * application.yml에 적어둔 secret key 문자열을 가져옴
     * 2) SecretKeySpec(...)
     * 문자열 secret key를 객체 형태로 가공하는 메서드임
     * 3) new NimbusJwtEncoder(new ImmutableSecret<>(key))
     * NimbusJwtEncoder: Spring Security의 표준 JWT 생성기
     * ImmutableSecret: 일부 시스템은 설계에 따라 secret key가 계속 바뀌는 경우도 있는데, 이 프로젝트에서는 항상 똑같은 key를 반환하는 것을 보장하는 클래스임
     */
    @Bean
    JwtEncoder jwtEncoder(@Value("${security.jwt.secret}") String secret) {
        SecretKey key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        return NimbusJwtEncoder.withSecretKey(key)
                .algorithm(MacAlgorithm.HS256)
                .build();
    }

}
