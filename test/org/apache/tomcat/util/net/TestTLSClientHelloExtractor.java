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
package org.apache.tomcat.util.net;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testSniHostName() {
        TLSClientHelloExtractor extractor =
                new TLSClientHelloExtractor(createClientHello("tomcat.apache.org"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("tomcat.apache.org", extractor.getSNIValue());
    }


    @Test
    public void testSniHostNameIsLowerCase() {
        // Host names are case insensitive. The SNI host name is used to select
        // the SSLHostConfig and is later matched with the protocol host name.
        TLSClientHelloExtractor extractor =
                new TLSClientHelloExtractor(createClientHello("Tomcat.Apache.ORG"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("tomcat.apache.org", extractor.getSNIValue());
    }


    @Test
    public void testSniHostNameTrailingPeriod() {
        // RFC 6066: the SNI host name must not include a trailing period
        ByteBuffer clientHello = createClientHello("tomcat.apache.org.");
        int position = clientHello.position();
        int limit = clientHello.limit();
        try {
            new TLSClientHelloExtractor(clientHello);
            Assert.fail("A SNI host name with a trailing period must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        // The buffer must always be returned to its original state
        Assert.assertEquals(position, clientHello.position());
        Assert.assertEquals(limit, clientHello.limit());
    }


    /*
     * Creates a minimal TLS client hello record with a single cipher suite and
     * a single extension (server_name) in write mode, i.e. as it would be after
     * being read from the network.
     */
    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] name = sniHostName.getBytes(StandardCharsets.UTF_8);
        int extensionsLength = 9 + name.length;
        int clientHelloLength = 43 + extensionsLength;

        ByteBuffer bb = ByteBuffer.allocate(1024);
        // TLS record header: handshake, record version, length
        bb.put((byte) 22);
        bb.put((byte) 3);
        bb.put((byte) 1);
        bb.putShort((short) (4 + clientHelloLength));
        // Handshake header: client hello, length (3 bytes)
        bb.put((byte) 1);
        bb.put((byte) ((clientHelloLength >> 16) & 0xFF));
        bb.put((byte) ((clientHelloLength >> 8) & 0xFF));
        bb.put((byte) (clientHelloLength & 0xFF));
        // Client version (TLS 1.2)
        bb.put((byte) 3);
        bb.put((byte) 3);
        // Random
        bb.put(new byte[32]);
        // Session ID (empty)
        bb.put((byte) 0);
        // Cipher suites: TLS_RSA_WITH_AES_128_CBC_SHA
        bb.putShort((short) 2);
        bb.putShort((short) 0x002f);
        // Compression methods: null
        bb.put((byte) 1);
        bb.put((byte) 0);
        // Extensions
        bb.putShort((short) extensionsLength);
        // server_name extension: type, data length, list length, name type
        // (host_name), name length, name
        bb.putShort((short) 0);
        bb.putShort((short) (5 + name.length));
        bb.putShort((short) (3 + name.length));
        bb.put((byte) 0);
        bb.putShort((short) name.length);
        bb.put(name);
        return bb;
    }
}
