package awesomemin.springauthbestpractice.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration // Spring에 이 클래스가 설정임을 알림
@EnableMethodSecurity // 메서드 위에 @PreAuthorize 사용 가능하도록 설정
public class SecurityConfig {

    /**
     * Spring Security는 Filter Chain 구조로 되어있다. 즉, 요청이 들어오면 여러 개의 필터를 통과해야 한다.
     * 이 클래스는 각 필터의 규칙을 정의한 것이다.
     * 1) csrf(csrf -> csrf.disable)
     * csrf 보호 기능을 끈 것이다.
     * 2) sessionManagement(...STATELESS)
     * 세션 생성 정책을 STATELESS로 설정한 것이다.
     * JWT를 사용할 땐 당연히 기본적으로 STATELESS로 설정하면 된다.
     * 3) authorizeHttpRequests(...)
     * URL별 접근 권한을 설정한 것이다.
     * 현재는 모든 엔드포인트를 열어두고, @PreAuthorize 어노테이션을 사용해 특정 엔드포인트만 보호할 수 있다
     * 4) oauth2ResourceServer(...jwt...)
     * 이 서버가 JWT를 검사하는 역할을 할 것이라고 선언.
     * 클라이언트는 Header에 Authorization: Bearer <Token>을 담아서 보내야 함.
     * 스프링 시큐리티가 자동으로 이 토큰을 가로채서 검증함.
     * 유효하면 통과, 유효하지 않으면 401 에러 던짐.
     * 설정은 application.yml에 적힌 바를 따름.
     */

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()))
                .build();
    }

    /**
     * 비밀번호를 해시할 때 BCrypt 해시 함수를 사용하겠다는 뜻.
     */
    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

}
