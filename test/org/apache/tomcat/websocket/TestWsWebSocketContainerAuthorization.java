/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.websocket.ClientEndpointConfig;
import javax.websocket.ClientEndpointConfig.Configurator;
import javax.websocket.ContainerProvider;
import javax.websocket.Session;
import javax.websocket.WebSocketContainer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.AuthenticatorBase;
import org.apache.catalina.authenticator.BasicAuthenticator;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.apache.tomcat.websocket.TesterMessageCountClient.TesterProgrammaticEndpoint;

/**
 * Checks that the credentials the WebSocket client generates in response to an authentication challenge are only
 * sent to the server that issued the challenge and are not retained once the handshake completes.
 */
public class TestWsWebSocketContainerAuthorization extends WebSocketBaseTest {

    private static final String USER = "Aladdin";
    private static final String PWD = "open sesame";
    private static final String ROLE = "role";
    private static final String URI_PROTECTED = "/protected";
    private static final String URI_OTHER = "/other";
    private static final String REDIRECT_PATH = "/redirect";


    @Test
    public void testAuthorizationNotSentAfterRedirect() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context protectedCtx = configureProtectedContext(tomcat);
        Tomcat.addServlet(protectedCtx, "redirect", new RedirectServlet());
        protectedCtx.addServletMappingDecoded(REDIRECT_PATH, "redirect");
        Context otherCtx = tomcat.addContext(URI_OTHER, null);
        otherCtx.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(otherCtx, "default", new DefaultServlet());
        otherCtx.addServletMappingDecoded("/", "default");

        tomcat.start();

        HeaderRecorder recorder = new HeaderRecorder();
        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig(recorder);

        connectAndClose(clientEndpointConfig, URI_PROTECTED + REDIRECT_PATH);

        // Initial request, authenticated request (redirected), request to redirect target
        Assert.assertEquals(3, recorder.authorizationSent.size());
        Assert.assertFalse(recorder.authorizationSent.get(0).booleanValue());
        Assert.assertTrue(recorder.authorizationSent.get(1).booleanValue());
        Assert.assertFalse("Credentials were sent to the redirect target",
                recorder.authorizationSent.get(2).booleanValue());
    }


    @Test
    public void testAuthorizationNotReusedForLaterConnection() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        configureProtectedContext(tomcat);
        Context otherCtx = tomcat.addContext(URI_OTHER, null);
        otherCtx.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(otherCtx, "default", new DefaultServlet());
        otherCtx.addServletMappingDecoded("/", "default");

        tomcat.start();

        HeaderRecorder recorder = new HeaderRecorder();
        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig(recorder);

        connectAndClose(clientEndpointConfig, URI_PROTECTED + "/");
        Assert.assertEquals(2, recorder.authorizationSent.size());
        Assert.assertTrue(recorder.authorizationSent.get(1).booleanValue());
        Assert.assertNull("Credentials retained after the handshake completed",
                clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));

        // Re-use the configuration for an endpoint that did not request authentication
        connectAndClose(clientEndpointConfig, URI_OTHER + "/");
        Assert.assertEquals(3, recorder.authorizationSent.size());
        Assert.assertFalse("Credentials were sent to a server that did not request them",
                recorder.authorizationSent.get(2).booleanValue());
    }


    private Context configureProtectedContext(Tomcat tomcat) {
        Context ctx = tomcat.addContext(URI_PROTECTED, null);
        ctx.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctx, "default", new DefaultServlet());
        ctx.addServletMappingDecoded("/", "default");

        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/*");

        tomcat.addUser(USER, PWD);
        tomcat.addRole(USER, ROLE);

        SecurityConstraint sc = new SecurityConstraint();
        sc.addAuthRole(ROLE);
        sc.addCollection(collection);
        ctx.addConstraint(sc);

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);

        AuthenticatorBase basicAuthenticator = new BasicAuthenticator();
        ctx.getPipeline().addValve(basicAuthenticator);
        return ctx;
    }


    private ClientEndpointConfig createClientEndpointConfig(Configurator configurator) {
        ClientEndpointConfig clientEndpointConfig =
                ClientEndpointConfig.Builder.create().configurator(configurator).build();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);
        clientEndpointConfig.getUserProperties().put(Constants.IO_TIMEOUT_MS_PROPERTY, "10000");
        return clientEndpointConfig;
    }


    private void connectAndClose(ClientEndpointConfig clientEndpointConfig, String path) throws Exception {
        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();
        Session wsSession = wsContainer.connectToServer(TesterProgrammaticEndpoint.class, clientEndpointConfig,
                new URI("ws://localhost:" + getPort() + path));
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();
    }


    private static class HeaderRecorder extends Configurator {

        private final List<Boolean> authorizationSent = new CopyOnWriteArrayList<>();

        @Override
        public void beforeRequest(Map<String, List<String>> headers) {
            authorizationSent.add(Boolean.valueOf(headers.containsKey(Constants.AUTHORIZATION_HEADER_NAME)));
        }
    }


    private static class RedirectServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.sendRedirect("ws://localhost:" + req.getLocalPort() + URI_OTHER + "/");
        }
    }
}
