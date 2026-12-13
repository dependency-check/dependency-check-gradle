/*
 * This file is part of dependency-check-gradle.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Copyright (c) 2026 Jeremy Long. All Rights Reserved.
 */
package org.owasp.dependencycheck.gradle.extension

import groovy.transform.CompileStatic
import org.gradle.api.Action
import org.gradle.api.tasks.Nested

/**
 * The analyzer settings that control how cached data is downloaded, shared by the update and analyze tasks.
 */
@CompileStatic
abstract class UpdateAnalyzerExtension {

    /**
     * The configuration extension for known exploited vulnerabilities settings.
     */
    @Nested abstract KEVExtension getKev()

    /**
     * The configuration extension for retirejs settings.
     */
    @Nested abstract RetireJSExtension getRetirejs()

    /**
     * Allows programmatic configuration of the KEV extension
     * @param config the action to configure the KEV extension
     * @return the KEV extension
     */
    def kev(Action<KEVExtension> config) {
        config.execute(kev)
        return kev
    }

    /**
     * Allows programmatic configuration of the retirejs extension
     * @param config the action to configure the retirejs extension
     * @return the retirejs extension
     */
    def retirejs(Action<RetireJSExtension> config) {
        config.execute(retirejs)
        return retirejs
    }
}
