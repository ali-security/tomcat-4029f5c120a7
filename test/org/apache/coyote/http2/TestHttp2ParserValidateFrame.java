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

import java.lang.reflect.Proxy;

import org.junit.Assert;
import org.junit.Test;

/*
 * Checks that Http2Parser.validateFrame() reports the more serious connection
 * level errors (oversized or invalid frames) before the stream level
 * "unexpected frame type" error. If the unexpected type is reported first, an
 * oversized frame received while the connection is waiting for the initial
 * SETTINGS frame is not rejected and the parser can try and read a payload that
 * does not fit in its buffer, holding the connection open indefinitely.
 */
public class TestHttp2ParserValidateFrame {

    private static final int MAX_FRAME_SIZE = 16384;


    @Test
    public void testOversizedHeadersWhenSettingsExpected() {
        Http2Exception e = validate(FrameType.SETTINGS, FrameType.HEADERS, 1, MAX_FRAME_SIZE + 1);
        Assert.assertTrue(e.getClass().getName(), e instanceof ConnectionException);
        Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, e.getError());
    }


    @Test
    public void testOversizedPingWhenSettingsExpected() {
        Http2Exception e = validate(FrameType.SETTINGS, FrameType.PING, 0, MAX_FRAME_SIZE + 1);
        Assert.assertTrue(e.getClass().getName(), e instanceof ConnectionException);
        Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, e.getError());
    }


    @Test
    public void testInvalidPingSizeWhenSettingsExpected() {
        Http2Exception e = validate(FrameType.SETTINGS, FrameType.PING, 0, 9);
        Assert.assertTrue(e.getClass().getName(), e instanceof ConnectionException);
        Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, e.getError());
    }


    @Test
    public void testPingOnStreamWhenSettingsExpected() {
        Http2Exception e = validate(FrameType.SETTINGS, FrameType.PING, 1, 8);
        Assert.assertTrue(e.getClass().getName(), e instanceof ConnectionException);
        Assert.assertEquals(Http2Error.PROTOCOL_ERROR, e.getError());
    }


    @Test
    public void testValidPingWhenSettingsExpected() {
        // Control. A valid frame of the wrong type is still rejected.
        Http2Exception e = validate(FrameType.SETTINGS, FrameType.PING, 0, 8);
        Assert.assertTrue(e.getClass().getName(), e instanceof StreamException);
        Assert.assertEquals(Http2Error.PROTOCOL_ERROR, e.getError());
    }


    private static Http2Exception validate(FrameType expected, FrameType frameType, int streamId,
            int payloadSize) {
        Http2Parser parser = new Http2Parser("test", createInput(), createOutput());
        try {
            parser.validateFrame(expected, frameType, streamId, 0, payloadSize);
        } catch (Http2Exception e) {
            return e;
        }
        Assert.fail("Frame should have been rejected");
        return null;
    }


    private static Http2Parser.Input createInput() {
        return (Http2Parser.Input) Proxy.newProxyInstance(TestHttp2ParserValidateFrame.class.getClassLoader(),
                new Class<?>[] { Http2Parser.Input.class }, (proxy, method, args) -> {
                    if ("getMaxFrameSize".equals(method.getName())) {
                        return Integer.valueOf(MAX_FRAME_SIZE);
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
    }


    private static Http2Parser.Output createOutput() {
        final HpackDecoder hpackDecoder = new HpackDecoder();
        return (Http2Parser.Output) Proxy.newProxyInstance(TestHttp2ParserValidateFrame.class.getClassLoader(),
                new Class<?>[] { Http2Parser.Output.class }, (proxy, method, args) -> {
                    if ("getHpackDecoder".equals(method.getName())) {
                        // Http2Parser obtains the decoder in its constructor
                        return hpackDecoder;
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
    }
}
