package io.yaazhi.forwardsecrecy.config;

import java.time.Instant;

import io.yaazhi.forwardsecrecy.controller.ECCController;
import io.yaazhi.forwardsecrecy.controller.X25519Controller;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration(proxyBeanMethods = false)
class LegacyApiDeprecation implements WebMvcConfigurer {
    private static final String SINCE = "@" + Instant.parse("2026-12-04T00:00:00Z").getEpochSecond();

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new HandlerInterceptor() {
            @Override
            public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
                if (handler instanceof HandlerMethod method
                        && (method.getBeanType() == ECCController.class || method.getBeanType() == X25519Controller.class)) {
                    response.setHeader("Deprecation", SINCE);
                }
                return true;
            }
        });
    }
}
