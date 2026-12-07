
package de.ea234.securitydemo.security.oauth2.service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import org.springframework.stereotype.Service;

@Service
public class KeycloakStatusService
{
  private static final String DISCOVERY_URL = "http://localhost:8180/realms/SecurityDemo/.well-known/openid-configuration";

  private final HttpClient    httpClient;

  public KeycloakStatusService()
  {

    this.httpClient = HttpClient.newBuilder().connectTimeout( Duration.ofSeconds( 1 ) ).build();
  }

  public boolean isAvailable()
  {
    try
    {
      HttpRequest request = HttpRequest.newBuilder()
          .uri(URI.create(DISCOVERY_URL))
          .timeout(Duration.ofSeconds(1))
          .GET()
          .build();

      HttpResponse< Void > response = httpClient.send( request, HttpResponse.BodyHandlers.discarding() );

      return response.statusCode() == 200;

    }
    catch ( Exception exception )
    {
      return false;
    }
  }
}
