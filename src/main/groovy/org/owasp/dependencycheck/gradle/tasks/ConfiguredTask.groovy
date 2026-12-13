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
 * Copyright (c) 2015 Jeremy Long. All Rights Reserved.
 */

package org.owasp.dependencycheck.gradle.tasks

import groovy.transform.CompileStatic
import org.gradle.api.DefaultTask
import org.gradle.api.InvalidUserDataException
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Nested
import org.owasp.dependencycheck.gradle.DependencyCheckPlugin
import org.owasp.dependencycheck.gradle.extension.DataExtension
import org.owasp.dependencycheck.gradle.extension.DependencyCheckExtension
import org.owasp.dependencycheck.gradle.extension.HostedSuppressionsExtension
import org.owasp.dependencycheck.gradle.extension.NvdExtension
import org.owasp.dependencycheck.gradle.extension.UpdateAnalyzerExtension
import org.owasp.dependencycheck.utils.Downloader
import org.owasp.dependencycheck.utils.Settings

import java.time.Duration

import static org.owasp.dependencycheck.utils.Settings.KEYS.*

/**
 * Standard class to read in the configuration and populated the ODC settings.
 *
 * @author Jeremy Long
 */
@CompileStatic
abstract class ConfiguredTask extends DefaultTask {
    @Internal
    DependencyCheckExtension defaults
    @Internal
    Settings settings
    @Internal
    String PROPERTIES_FILE = 'task.properties'

    @Internal
    final Property<Boolean> autoUpdate
    @Internal
    final Property<Boolean> failOnError
    @Internal
    final Property<Duration> connectionTimeout
    @Internal
    final Property<Duration> readTimeout

    @Nested abstract NvdExtension getNvd()
    @Nested abstract DataExtension getData()
    @Nested abstract HostedSuppressionsExtension getHostedSuppressions()
    @Nested abstract UpdateAnalyzerExtension getAnalyzers()

    ConfiguredTask() {
        this.defaults = project.extensions.getByName(DependencyCheckPlugin.CHECK_EXTENSION_NAME) as DependencyCheckExtension
        def objects = project.objects

        this.autoUpdate = objects.property(Boolean).convention(defaults.autoUpdate)
        this.failOnError = objects.property(Boolean).convention(defaults.failOnError)
        this.connectionTimeout = objects.property(Duration).convention(defaults.connectionTimeout)
        this.readTimeout = objects.property(Duration).convention(defaults.readTimeout)

        nvd.apiKey.convention(defaults.nvd.apiKey)
        nvd.endpoint.convention(defaults.nvd.endpoint)
        nvd.delay.convention(defaults.nvd.delay)
        nvd.resultsPerPage.convention(defaults.nvd.resultsPerPage)
        nvd.maxRetryCount.convention(defaults.nvd.maxRetryCount)
        nvd.validForHours.convention(defaults.nvd.validForHours)
        nvd.datafeedUrl.convention(defaults.nvd.datafeedUrl)
        nvd.datafeedUser.convention(defaults.nvd.datafeedUser)
        nvd.datafeedPassword.convention(defaults.nvd.datafeedPassword)
        nvd.datafeedBearerToken.convention(defaults.nvd.datafeedBearerToken)
        nvd.datafeedStartYear.convention(defaults.nvd.datafeedStartYear)

        data.directory.convention(defaults.data.directory)
        data.connectionString.convention(defaults.data.connectionString)
        data.username.convention(defaults.data.username)
        data.password.convention(defaults.data.password)
        data.driver.convention(defaults.data.driver)
        data.driverPath.convention(defaults.data.driverPath)

        hostedSuppressions.enabled.convention(defaults.hostedSuppressions.enabled)
        hostedSuppressions.forceupdate.convention(defaults.hostedSuppressions.forceupdate)
        hostedSuppressions.url.convention(defaults.hostedSuppressions.url)
        hostedSuppressions.user.convention(defaults.hostedSuppressions.user)
        hostedSuppressions.password.convention(defaults.hostedSuppressions.password)
        hostedSuppressions.bearerToken.convention(defaults.hostedSuppressions.bearerToken)
        hostedSuppressions.validForHours.convention(defaults.hostedSuppressions.validForHours)

        analyzers.kev.enabled.convention(defaults.analyzers.kev.enabled)
        analyzers.kev.url.convention(defaults.analyzers.kev.url)
        analyzers.kev.validForHours.convention(defaults.analyzers.kev.validForHours)
        analyzers.kev.user.convention(defaults.analyzers.kev.user)
        analyzers.kev.password.convention(defaults.analyzers.kev.password)
        analyzers.kev.bearerToken.convention(defaults.analyzers.kev.bearerToken)

        analyzers.retirejs.enabled.convention(defaults.analyzers.retirejs.enabled)
        analyzers.retirejs.forceupdate.convention(defaults.analyzers.retirejs.forceupdate)
        analyzers.retirejs.retireJsUrl.convention(defaults.analyzers.retirejs.retireJsUrl)
        analyzers.retirejs.user.convention(defaults.analyzers.retirejs.user)
        analyzers.retirejs.password.convention(defaults.analyzers.retirejs.password)
        analyzers.retirejs.bearerToken.convention(defaults.analyzers.retirejs.bearerToken)
        analyzers.retirejs.filterNonVulnerable.convention(defaults.analyzers.retirejs.filterNonVulnerable)
        analyzers.retirejs.filters.convention(defaults.analyzers.retirejs.filters)
    }

    /**
     * Initializes the settings object. If the setting is not set the
     * default from dependency-check-core is used.
     */
    protected void initializeSettings() {
        settings = new Settings()

        InputStream taskProperties = null
        try {
            taskProperties = this.getClass().getClassLoader().getResourceAsStream(PROPERTIES_FILE)
            settings.mergeProperties(taskProperties)
        } catch (IOException ex) {
            logger.warn('Unable to load the dependency-check gradle task.properties file.')
            logger.debug('', ex)
        } finally {
            if (taskProperties != null) {
                try {
                    taskProperties.close()
                } catch (IOException ex) {
                    logger.debug("", ex)
                }
            }
        }
        settings.setBooleanIfNotNull(AUTO_UPDATE, autoUpdate.getOrNull())
        configureProxy(settings)
        settings.setStringIfNotNull(DATA_DIRECTORY, data.directory.getOrNull())
        settings.setStringIfNotEmpty(DB_DRIVER_NAME, data.driver.getOrNull())
        settings.setStringIfNotEmpty(DB_DRIVER_PATH, data.driverPath.getOrNull())
        settings.setStringIfNotEmpty(DB_CONNECTION_STRING, data.connectionString.getOrNull())
        settings.setStringIfNotEmpty(DB_USER, data.username.getOrNull())
        settings.setStringIfNotEmpty(DB_PASSWORD, data.password.getOrNull())
        settings.setStringIfNotEmpty(NVD_API_KEY, nvd.apiKey.getOrNull())
        settings.setStringIfNotEmpty(NVD_API_ENDPOINT, nvd.endpoint.getOrNull())
        settings.setIntIfNotNull(NVD_API_DELAY, nvd.delay.getOrNull())
        settings.setIntIfNotNull(NVD_API_RESULTS_PER_PAGE, nvd.resultsPerPage.getOrNull())
        settings.setIntIfNotNull(NVD_API_MAX_RETRY_COUNT, nvd.maxRetryCount.getOrNull())
        settings.setIntIfNotNull(NVD_API_VALID_FOR_HOURS, nvd.validForHours.getOrNull())
        settings.setStringIfNotEmpty(NVD_API_DATAFEED_URL, nvd.datafeedUrl.getOrNull())
        if (nvd.datafeedUser.getOrNull() && nvd.datafeedPassword.getOrNull()) {
            settings.setStringIfNotEmpty(NVD_API_DATAFEED_USER, nvd.datafeedUser.getOrNull())
            settings.setStringIfNotEmpty(NVD_API_DATAFEED_PASSWORD, nvd.datafeedPassword.getOrNull())
        }
        settings.setStringIfNotEmpty(NVD_API_DATAFEED_BEARER_TOKEN, nvd.datafeedBearerToken.getOrNull())
        settings.setIntIfNotNull(CONNECTION_TIMEOUT, connectionTimeout.map { it.toMillis().intValue() }.getOrNull())
        settings.setIntIfNotNull(CONNECTION_READ_TIMEOUT, readTimeout.map { it.toMillis().intValue() }.getOrNull())

        settings.setBooleanIfNotNull(HOSTED_SUPPRESSIONS_ENABLED, hostedSuppressions.enabled.getOrNull())
        settings.setBooleanIfNotNull(HOSTED_SUPPRESSIONS_FORCEUPDATE, hostedSuppressions.forceupdate.getOrNull())
        settings.setStringIfNotNull(HOSTED_SUPPRESSIONS_URL, hostedSuppressions.url.getOrNull())
        settings.setStringIfNotNull(HOSTED_SUPPRESSIONS_USER, hostedSuppressions.user.getOrNull())
        settings.setStringIfNotNull(HOSTED_SUPPRESSIONS_PASSWORD, hostedSuppressions.password.getOrNull())
        settings.setStringIfNotNull(HOSTED_SUPPRESSIONS_BEARER_TOKEN, hostedSuppressions.bearerToken.getOrNull())
        if (hostedSuppressions.validForHours.getOrNull() != null) {
            if (hostedSuppressions.validForHours.getOrNull() >= 0) {
                settings.setInt(HOSTED_SUPPRESSIONS_VALID_FOR_HOURS, hostedSuppressions.validForHours.getOrNull())
            } else {
                throw new InvalidUserDataException('Invalid setting: `validForHours` must be 0 or greater')
            }
        }

        settings.setBooleanIfNotNull(ANALYZER_KNOWN_EXPLOITED_ENABLED, analyzers.kev.enabled.getOrNull())
        settings.setStringIfNotNull(KEV_URL, analyzers.kev.url.getOrNull())
        settings.setIntIfNotNull(KEV_CHECK_VALID_FOR_HOURS, analyzers.kev.validForHours.getOrNull())
        settings.setStringIfNotNull(KEV_USER, analyzers.kev.user.getOrNull())
        settings.setStringIfNotNull(KEV_PASSWORD, analyzers.kev.password.getOrNull())
        settings.setStringIfNotNull(KEV_BEARER_TOKEN, analyzers.kev.bearerToken.getOrNull())

        settings.setBooleanIfNotNull(ANALYZER_RETIREJS_ENABLED, analyzers.retirejs.enabled.getOrNull())
        settings.setBooleanIfNotNull(ANALYZER_RETIREJS_FORCEUPDATE, analyzers.retirejs.forceupdate.getOrNull())
        settings.setStringIfNotNull(ANALYZER_RETIREJS_REPO_JS_URL, analyzers.retirejs.retireJsUrl.getOrNull())
        settings.setStringIfNotNull(ANALYZER_RETIREJS_REPO_JS_USER, analyzers.retirejs.user.getOrNull())
        settings.setStringIfNotNull(ANALYZER_RETIREJS_REPO_JS_PASSWORD, analyzers.retirejs.password.getOrNull())
        settings.setStringIfNotNull(ANALYZER_RETIREJS_REPO_JS_BEARER_TOKEN, analyzers.retirejs.bearerToken.getOrNull())
        settings.setBooleanIfNotNull(ANALYZER_RETIREJS_FILTER_NON_VULNERABLE, analyzers.retirejs.filterNonVulnerable.getOrNull())
        settings.setArrayIfNotEmpty(ANALYZER_RETIREJS_FILTERS, analyzers.retirejs.filters.getOrElse([]))
        Downloader.getInstance().configure(settings)
    }

    private void configureProxy(Settings settings) {
        String sysProxyHost = System.getProperty("https.proxyHost", System.getProperty("http.proxyHost"))
        if (sysProxyHost) {
            String sysProxyPort = System.getProperty("https.proxyPort", System.getProperty("http.proxyPort"))
            if (sysProxyPort) {
                try {
                    Integer.parseInt(sysProxyPort)
                } catch (NumberFormatException ignored) {
                    logger.warn("Unable to convert the configured `http.proxyPort` to a number: ${sysProxyPort}")
                }
            }
            String sysProxyUser = System.getProperty("https.proxyUser", System.getProperty("http.proxyUser"))
            String sysProxyPassword = System.getProperty("https.proxyPassword", System.getProperty("http.proxyPassword"))
            String sysNonProxyHosts = System.getProperty("https.nonProxyHosts", System.getProperty("http.nonProxyHosts"))
            settings.setStringIfNotEmpty(PROXY_SERVER, sysProxyHost)
            settings.setStringIfNotEmpty(PROXY_PORT, sysProxyPort)
            settings.setStringIfNotEmpty(PROXY_USERNAME, sysProxyUser)
            settings.setStringIfNotEmpty(PROXY_PASSWORD, sysProxyPassword)
            settings.setStringIfNotEmpty(PROXY_NON_PROXY_HOSTS, sysNonProxyHosts?.tokenize("|")?.join("|"))
        }


    }
}
