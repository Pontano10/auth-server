package es.construk.authserver.config;

import java.io.IOException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.ViewControllerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.PathResourceResolver;

@Slf4j
@Configuration
public class PortalAdminStaticConfig implements WebMvcConfigurer {

  @Value("${portal-admin.static-location:file:/app/static/portal-admin/}")
  private String staticLocation;

  @Override
  public void addViewControllers(ViewControllerRegistry registry) {
    registry.addViewController("/portal-admin").setViewName("forward:/portal-admin/index.html");
    registry.addViewController("/portal-admin/").setViewName("forward:/portal-admin/index.html");
  }

  @Override
  public void addResourceHandlers(ResourceHandlerRegistry registry) {
    registry
        .addResourceHandler("/portal-admin/**")
        .addResourceLocations("classpath:/static/portal-admin/", staticLocation)
        .resourceChain(true)
        .addResolver(
            new PathResourceResolver() {
              @Override
              protected Resource getResource(String resourcePath, Resource location) {
                try {
                  Resource requested = super.getResource(resourcePath, location);
                  if (requested != null) return requested;
                  if (!resourcePath.contains(".") || resourcePath.startsWith("app/")) {
                    return super.getResource("index.html", location);
                  }
                } catch (IOException e) {
                  logger.error("Unable to load portal resource (" + e.getClass().getSimpleName() + ")");
                  return null;
                }
                return null;
              }
            });
  }
}
