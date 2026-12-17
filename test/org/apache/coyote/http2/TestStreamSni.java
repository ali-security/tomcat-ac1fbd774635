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
package org.apache.coyote.http2;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.http2.HpackDecoder.HeaderEmitter;
import org.apache.tomcat.util.net.AbstractEndpoint;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.NioEndpoint.NioSocketWrapper;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SocketBufferHandler;

/**
 * Checks that the HTTP/2 <code>:authority</code> pseudo header is matched with
 * the SSLHostConfig selected by the TLS handshake (strict SNI) and that every
 * request has to provide an authority.
 * <p>
 * Requests for a virtual host with a different SSLHostConfig than the one
 * used for the TLS handshake - that may, for example, require a client
 * certificate - must be rejected.
 */
public class TestStreamSni {

    private static Http2UpgradeHandler createHandler(String sniHostName, boolean sslEnabled,
            boolean strictSni) {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(sslEnabled);
        endpoint.setStrictSni(strictSni);
        addSslHostConfig(endpoint, "_default_");
        addSslHostConfig(endpoint, "localhost");
        addSslHostConfig(endpoint, "foobar");

        NioSocketWrapper socketWrapper = new NioSocketWrapper(
                new NioChannel(null, new SocketBufferHandler(1024, 1024, false)), endpoint);
        // The SNI host name, if any, sent by the client in the TLS handshake
        socketWrapper.setSniHostName(sniHostName);

        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);
        handler.setSocketWrapper(socketWrapper);
        return handler;
    }


    private static void addSslHostConfig(AbstractEndpoint<?> endpoint, String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setHostName(hostName);
        endpoint.addSslHostConfig(sslHostConfig);
    }


    private static void emitRequestHeaders(HeaderEmitter emitter, String authority) {
        emitter.emitHeader(":method", "GET", false);
        emitter.emitHeader(":scheme", "https", false);
        emitter.emitHeader(":path", "/simple", false);
        if (authority != null) {
            emitter.emitHeader(":authority", authority, false);
        }
    }


    private static Stream createStream(Http2UpgradeHandler handler, String authority) {
        Stream stream = new Stream(Integer.valueOf(3), handler);
        emitRequestHeaders(stream, authority);
        return stream;
    }


    private static void doTestRejected(String sniHostName, String authority) {
        Stream stream = createStream(createHandler(sniHostName, true, true), authority);
        try {
            stream.checkAuthority();
            Assert.fail("Request for [" + authority + "] on a TLS connection with SNI [" +
                    sniHostName + "] must be rejected");
        } catch (ConnectionException expected) {
            Assert.assertEquals(Http2Error.COMPRESSION_ERROR, expected.getError());
        } catch (StreamException se) {
            Assert.fail(se.getMessage());
        }
    }


    private static void doTestAllowed(String sniHostName, boolean sslEnabled, boolean strictSni,
            String authority) throws Exception {
        Stream stream = createStream(createHandler(sniHostName, sslEnabled, strictSni), authority);
        stream.checkAuthority();
    }


    @Test
    public void testAuthorityMatchesSni() throws Exception {
        doTestAllowed("localhost", true, true, "localhost:8443");
        doTestAllowed("localhost", true, true, "LocalHost");
        doTestAllowed("foobar", true, true, "foobar");
    }


    @Test
    public void testAuthorityDoesNotMatchSni() {
        // TLS handshake for [localhost] then a request for [foobar]
        doTestRejected("localhost", "foobar:8443");
        doTestRejected("localhost", "foobar");
        doTestRejected("foobar", "localhost");
    }


    @Test
    public void testAuthorityCaseDoesNotMatchSni() {
        doTestRejected("localhost", "FOOBAR");
        doTestRejected("localhost", "FooBar:8443");
    }


    @Test
    public void testAuthorityTrailingPeriodDoesNotMatchSni() {
        doTestRejected("localhost", "foobar.");
        doTestRejected("localhost", "foobar.:8443");
    }


    @Test
    public void testNoSniAndAuthorityIsNotTheDefaultConfig() throws Exception {
        // No SNI so the TLS handshake used the default SSLHostConfig
        doTestRejected(null, "foobar");
        doTestRejected(null, "localhost:8443");
        // [unknown] has no SSLHostConfig of its own so it uses the default one
        doTestAllowed(null, true, true, "unknown");
    }


    @Test
    public void testSniAuthorityMismatchUsingSameConfig() throws Exception {
        // Neither host name has its own SSLHostConfig so both use the default
        doTestAllowed("unknown1", true, true, "unknown2");
    }


    @Test
    public void testStrictSniDisabled() throws Exception {
        doTestAllowed("localhost", true, false, "foobar");
        doTestAllowed(null, true, false, "foobar");
    }


    @Test
    public void testNotSslEnabled() throws Exception {
        doTestAllowed(null, false, true, "foobar");
    }


    @Test
    public void testAuthorityMissing() throws Exception {
        // Without an authority the host name can't be checked against SNI
        Stream stream = createStream(createHandler("localhost", true, true), null);
        try {
            stream.checkAuthority();
            Assert.fail("A request without an authority must be rejected");
        } catch (StreamException expected) {
            Assert.assertEquals(Http2Error.PROTOCOL_ERROR, expected.getError());
            Assert.assertEquals(3, expected.getStreamId());
        }
    }


    @Test
    public void testHeadersEndRejectsAuthorityNotMatchingSni() throws Exception {
        // Process the headers as the parser does for a HEADERS frame
        Http2UpgradeHandler handler = createHandler("localhost", true, true);
        HeaderEmitter emitter = handler.headersStart(3);
        emitRequestHeaders(emitter, "foobar");
        try {
            handler.headersEnd(3);
            Assert.fail("Request for [foobar] on a TLS connection with SNI [localhost] must be rejected");
        } catch (ConnectionException expected) {
            Assert.assertEquals(Http2Error.COMPRESSION_ERROR, expected.getError());
        }
    }
}
